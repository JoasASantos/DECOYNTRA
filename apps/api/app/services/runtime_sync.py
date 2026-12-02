"""Keep sensors serving what the control plane says is deployed.

Sensors hold routes in memory, so a restart (or an update that failed to reach them) leaves lures missing or with
stale counter-agent settings. A reconcile pass lists what the runtime serves through the deployment controller,
compares a config digest per lure, re-pushes missing or drifted lures and retires routes for lures that are no
longer deployed. Unknown routes are left alone: they may belong to another control plane.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx
from deception_sdk import route_digest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.db.models import DeceptionAsset, Tenant
from app.db.session import set_tenant_rls_context

logger = logging.getLogger("decoyntra.runtime_sync")


def desired_digest(asset: DeceptionAsset) -> str:
    from app.routers.mirage import DEFAULT_COUNTER_AGENT  # same default the deploy path sends

    from app.services.template_registry import routes_for_asset

    ca = json.loads(asset.config_json or "{}").get("counter_agent", DEFAULT_COUNTER_AGENT)
    return route_digest(asset.template_id, asset.endpoint_path, ca, routes_for_asset(asset))


async def runtime_routes() -> list[dict[str, Any]] | None:
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(f"{settings.deployment_controller_url}/controller/assets",
                                 headers={"X-Controller-Token": settings.controller_token})
            r.raise_for_status()
            return r.json()
    except Exception as exc:  # noqa: BLE001 - controller or runtime down is a normal, reported state
        logger.info("runtime sync: controller unreachable (%s)", exc)
        return None


def compare(assets: list[DeceptionAsset], served: list[dict[str, Any]]) -> dict[str, list[DeceptionAsset]]:
    by_id = {r["asset_id"]: r for r in served}
    missing, drifted, retire = [], [], []
    for a in assets:
        if a.lifecycle_status == "deployed":
            r = by_id.get(a.id)
            if r is None:
                missing.append(a)
            elif r.get("digest") != desired_digest(a):
                drifted.append(a)
        elif a.id in by_id:
            retire.append(a)
    return {"missing": missing, "drifted": drifted, "retire": retire}


async def sync_tenant(db: Session, tenant_id: str, served: list[dict[str, Any]] | None = None, apply: bool = True) -> dict[str, Any]:
    from app.routers.mirage import _notify_deployment_controller  # local import: router depends on services

    served = served if served is not None else await runtime_routes()
    if served is None:
        return {"reachable": False, "deployed": 0, "in_sync": 0, "missing": 0, "drifted": 0, "retired": 0, "pushed": 0}
    set_tenant_rls_context(db, tenant_id)
    assets = db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == tenant_id)).all()
    diff = compare(assets, [r for r in served if r.get("tenant_id") == tenant_id])
    pushed = 0
    if apply:
        for a in diff["missing"] + diff["drifted"]:
            pushed += await _notify_deployment_controller("deploy", a) == "healthy"
        for a in diff["retire"]:
            await _notify_deployment_controller("retire", a)
    deployed = sum(1 for a in assets if a.lifecycle_status == "deployed")
    out_of_sync = len(diff["missing"]) + len(diff["drifted"])
    return {"reachable": True, "deployed": deployed, "in_sync": deployed - out_of_sync + pushed,
            "missing": len(diff["missing"]), "drifted": len(diff["drifted"]), "retired": len(diff["retire"]) if apply else 0,
            "pushed": pushed}


async def reconcile(bind) -> dict[str, int]:
    served = await runtime_routes()
    if served is None:
        return {"reachable": 0}
    factory = sessionmaker(bind=bind)
    with factory() as db:
        tenant_ids = list(db.scalars(select(Tenant.id)).all())
    totals = {"reachable": 1, "pushed": 0, "retired": 0}
    for tid in tenant_ids:
        with factory() as db:
            r = await sync_tenant(db, tid, served)
            totals["pushed"] += r["pushed"]
            totals["retired"] += r["retired"]
    if totals["pushed"] or totals["retired"]:
        logger.info("runtime sync: re-pushed %s lures, retired %s routes", totals["pushed"], totals["retired"])
    return totals


async def run_reconciler(bind, interval: float) -> None:
    logger.info("runtime reconciler started (every %.0fs)", interval)
    while True:
        try:
            await reconcile(bind)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("runtime reconcile pass failed; retrying next interval")
        await asyncio.sleep(interval)

"""Fan-out of SENTINEL alerts and indicators to tenant-configured live connectors."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from integration_connectors import CONNECTOR_SPECS, BaseLiveConnector, ConnectorError, ConnectorResult, build_connector
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.secret_box import SecretBoxError, unseal
from app.db.models import IntegrationConnector
from app.db.session import set_tenant_rls_context

logger = logging.getLogger("decoyntra.connectors")

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
# Tests inject an httpx.MockTransport here; production leaves it None (real network + DNS SSRF re-check).
TRANSPORT_OVERRIDE: httpx.AsyncBaseTransport | None = None
_background: set[asyncio.Task] = set()


def instantiate(row: IntegrationConnector) -> BaseLiveConnector:
    if row.connector_type not in CONNECTOR_SPECS:
        raise ConnectorError(f"Connector type '{row.connector_type}' is not an outbound connector.")
    try:
        secrets = unseal(row.secret_ciphertext)
    except SecretBoxError as exc:
        raise ConnectorError(str(exc)) from exc
    return build_connector(
        row.connector_type,
        json.loads(row.config_json or "{}"),
        secrets,
        allow_private=settings.allow_private_integration_targets,
        verify_tls=settings.integration_verify_tls,
        transport=TRANSPORT_OVERRIDE,
    )


def record_result(db: Session, row: IntegrationConnector, result: ConnectorResult | None, error: str | None = None) -> None:
    row.last_dispatch_at = datetime.now(timezone.utc)
    if error is not None:
        row.last_status, row.last_error = "error", error[:1000]
    elif result is not None:
        row.last_status = "ok" if result.ok else "error"
        row.last_error = "" if result.ok else result.detail[:1000]


async def run_safely(coro_factory) -> tuple[ConnectorResult | None, str | None]:
    try:
        return await coro_factory(), None
    except ConnectorError as exc:
        return None, str(exc)
    except httpx.HTTPError as exc:
        return None, f"{type(exc).__name__}: {exc}"[:500]
    except Exception as exc:  # never let a remote SIEM break ingestion
        logger.exception("connector dispatch failed")
        return None, f"unexpected error: {type(exc).__name__}"


def _eligible(db: Session, tenant_id: str, severity: str) -> list[IntegrationConnector]:
    rows = db.scalars(
        select(IntegrationConnector).where(
            IntegrationConnector.tenant_id == tenant_id,
            IntegrationConnector.enabled.is_(True),
            IntegrationConnector.forward_alerts.is_(True),
        )
    ).all()
    rank = SEVERITY_RANK.get(severity, 0)
    out = []
    for r in rows:
        spec = CONNECTOR_SPECS.get(r.connector_type)
        if spec and "alerts" in spec["cls"].capabilities and rank >= SEVERITY_RANK.get(r.min_severity, 2):
            out.append(r)
    return out


async def _deliver(bind, tenant_id: str, connector_ids: list[str], alert: dict[str, Any]) -> list[dict[str, Any]]:
    session_factory = sessionmaker(bind=bind, expire_on_commit=False)
    summaries = []
    with session_factory() as db:
        set_tenant_rls_context(db, tenant_id)
        rows = db.scalars(select(IntegrationConnector).where(
            IntegrationConnector.tenant_id == tenant_id, IntegrationConnector.id.in_(connector_ids))).all()
        for row in rows:
            async def send(row=row):
                return await instantiate(row).send_alerts([alert])
            result, error = await run_safely(send)
            record_result(db, row, result, error)
            summaries.append({"connector_id": row.id, "ok": bool(result and result.ok), "error": error})
        db.commit()
    return summaries


async def dispatch_alert(db: Session, tenant_id: str, alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Forward a freshly created alert. Background by default so ingestion latency never depends on a remote SIEM."""
    targets = _eligible(db, tenant_id, str(alert.get("severity", "low")))
    if not targets:
        return []
    ids = [t.id for t in targets]
    bind = db.get_bind()
    if settings.connector_dispatch_mode == "inline":
        return await _deliver(bind, tenant_id, ids, alert)
    task = asyncio.create_task(_deliver(bind, tenant_id, ids, alert))
    _background.add(task)
    task.add_done_callback(_background.discard)
    return [{"connector_id": i, "scheduled": True} for i in ids]

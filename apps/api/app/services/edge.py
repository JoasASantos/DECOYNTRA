"""Edge diversion: Cloudflare Workers that send recognised offensive agents from a real site into a lure.

The control plane owns the edge key (Fernet-sealed). It is pushed to the sensor with the lure's route, so the sensor
can verify what the Worker forwards, and it is bound to the Worker as a secret (by the Cloudflare connector, or by the
operator with ``wrangler secret put``). The key is shown once, when it is created or rotated; never afterwards.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from agent_signatures import RequestContext, attribute, default_catalog
from edge_worker import COMPATIBILITY_DATE, build_script, edge_rules, wrangler_toml
from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from app.core.config import settings
from app.core.secret_box import seal, unseal
from app.db.models import DeceptionAsset, EdgeWorker, IntegrationConnector

DEFAULT_OPTIONS: dict[str, Any] = {
    "divert_tiers": ["T1"], "ttl_minutes": 360, "inspect_body": True, "exclude_paths": [], "allowlist": [],
    "route": "", "zone_name": "",
}
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class EdgeError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def validate_origin(origin: str) -> str:
    """The honeypot's public origin: https, no path. Plain http only for a local sensor in development."""
    parts = urlsplit((origin or "").strip())
    host = (parts.hostname or "").lower()
    if not host or parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise EdgeError("Honeypot address must be an origin like https://honeypot.example.com (no path).")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOCAL_HOSTS and settings.decoyntra_env in {"development", "test"}):
        raise EdgeError("Honeypot address must use https.")
    return f"{parts.scheme}://{parts.netloc}"


def clean_options(raw: dict[str, Any]) -> dict[str, Any]:
    o = {**DEFAULT_OPTIONS, **{k: v for k, v in (raw or {}).items() if k in DEFAULT_OPTIONS}}
    tiers = [t for t in o["divert_tiers"] if t in ("T1", "T2")]
    if not tiers:
        raise EdgeError("Choose at least one fingerprint tier that diverts.")
    paths = [str(p).strip() for p in o["exclude_paths"] if str(p).strip()]
    if any(not p.startswith("/") for p in paths):
        raise EdgeError("Excluded paths must start with /.")
    addrs = [str(a).strip() for a in o["allowlist"] if str(a).strip()]
    if any(not re.fullmatch(r"[0-9a-fA-F:.]{2,45}", a) for a in addrs):
        raise EdgeError("Allowlist entries must be IP addresses.")
    route = str(o["route"] or "").strip()
    if route and not re.fullmatch(r"[A-Za-z0-9*.\-]+(/[^\s]*)?", route):
        raise EdgeError("Route must look like example.com/* .")
    return {"divert_tiers": sorted(set(tiers)), "ttl_minutes": max(5, min(int(o["ttl_minutes"]), 1440)),
            "inspect_body": bool(o["inspect_body"]), "exclude_paths": paths[:50], "allowlist": addrs[:200],
            "route": route, "zone_name": str(o["zone_name"] or "").strip()[:255]}


def new_key() -> str:
    return secrets.token_urlsafe(32)


def key_of(worker: EdgeWorker) -> str:
    return unseal(worker.key_ciphertext)["key"]


def key_for_asset(asset: DeceptionAsset) -> str:
    db = object_session(asset)
    if db is None:
        return ""
    worker = db.scalars(select(EdgeWorker).where(EdgeWorker.tenant_id == asset.tenant_id, EdgeWorker.asset_id == asset.id)).first()
    return key_of(worker) if worker else ""


def script_for(worker: EdgeWorker, asset: DeceptionAsset) -> str:
    o = json.loads(worker.options_json or "{}")
    return build_script(default_catalog(), lure_prefix=asset.endpoint_path, divert_tiers=o["divert_tiers"], mode=worker.mode,
                        ttl_minutes=o["ttl_minutes"], inspect_body=o["inspect_body"], exclude_paths=o["exclude_paths"],
                        allowlist=o["allowlist"], worker_name=worker.name)


def wrangler_for(worker: EdgeWorker) -> str:
    o = json.loads(worker.options_json or "{}")
    return wrangler_toml(worker.name, worker.honeypot_origin, o.get("route") or None, o.get("zone_name") or None)


def serialize(worker: EdgeWorker, asset: DeceptionAsset | None, connector: IntegrationConnector | None = None) -> dict[str, Any]:
    o = json.loads(worker.options_json or "{}")

    def iso(d: datetime | None) -> str | None:
        return None if d is None else (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).isoformat()

    return {
        "id": worker.id, "name": worker.name, "asset_id": worker.asset_id, "asset_name": asset.name if asset else None,
        "lure_prefix": asset.endpoint_path if asset else None, "lure_live": bool(asset and asset.lifecycle_status == "deployed"),
        "protected_site": worker.protected_site, "honeypot_origin": worker.honeypot_origin, "mode": worker.mode, "options": o,
        "connector_id": worker.connector_id, "connector_name": connector.name if connector else None,
        "status": worker.status, "last_error": worker.last_error, "deployed_at": iso(worker.deployed_at),
        "created_at": iso(worker.created_at), "updated_at": iso(worker.updated_at),
        "rules": len(edge_rules(default_catalog(), set(o.get("divert_tiers", ["T1"])))),
    }


def simulate(method: str, path: str, headers: dict[str, str], body: str, source_ip: str, divert_tiers: list[str]) -> dict[str, Any]:
    """What the Worker decides for one request, computed with the same catalog."""
    hits = default_catalog().match(RequestContext(method=method.upper(), uri=path or "/", headers=headers, body=body[:16_384],
                                                  source_ip=source_ip), max_hits=50)
    diverting = [h for h in hits if h.tier in divert_tiers]
    verdict = attribute(hits)
    return {
        "decision": "divert" if diverting else "origin",
        "framework": verdict.attributed_framework or (verdict.candidate_frameworks[0]["framework"] if verdict.candidate_frameworks else None),
        "best_tier": verdict.best_tier,
        "hits": [{"signature_id": h.signature_id, "tier": h.tier, "frameworks": h.frameworks, "field": h.field,
                  "description": h.description, "diverts": h.tier in divert_tiers} for h in hits[:15]],
    }


__all__ = ["COMPATIBILITY_DATE", "EdgeError", "clean_options", "key_for_asset", "key_of", "new_key", "script_for", "serialize",
           "simulate", "validate_origin", "wrangler_for", "NAME_RE"]

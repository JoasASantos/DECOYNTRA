"""Per-tenant live SIEM / Threat-Intel connectors: Elastic, Splunk HEC, Microsoft Sentinel, MISP, TAXII 2.1."""

from __future__ import annotations

import json
import secrets as pysecrets
from typing import Any, Literal

from agent_signatures import default_catalog
from agent_stix import catalog_to_stix, tenant_indicators_to_stix
from fastapi import APIRouter, Depends, HTTPException, Query, status
from integration_connectors import CONNECTOR_SPECS, ConnectorError, build_connector
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.secret_box import seal, token_digest, unseal
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import ConnectorDelivery, DeceptionEventRecord, IntegrationConnector, SentinelAlert, ThreatIndicatorRecord
from app.db.session import get_db, set_tenant_rls_context
from app.services.audit import record_audit_event
from app.services.connector_dispatch import (
    SEVERITY_RANK,
    delivery_counts,
    instantiate,
    process_tenant,
    record_result,
    run_safely,
    utcnow,
)

router = APIRouter(prefix="/connectors", tags=["SIEM & Threat-Intel Connectors"])

INBOUND_TYPES = {
    "taxii_server": {
        "name": "DECOYNTRA TAXII 2.1 server (inbound pull for SIEM/TIP)",
        "config": ["collections"],
        "required": [],
        "secrets": [],
        "required_secrets": [],
        "capabilities": ["serve_taxii"],
    }
}
Severity = Literal["low", "medium", "high", "critical"]


class ConnectorCreate(BaseModel):
    connector_type: str
    name: str = Field(min_length=2, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    forward_alerts: bool = True
    min_severity: Severity = "high"


class ConnectorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    config: dict[str, Any] | None = None
    secrets: dict[str, str] | None = None  # merged; send "" to clear a key
    enabled: bool | None = None
    forward_alerts: bool | None = None
    min_severity: Severity | None = None


class PushIndicatorsRequest(BaseModel):
    scope: Literal["agent_catalog", "tenant", "observed_attackers"] = "agent_catalog"
    min_risk: int = Field(default=75, ge=0, le=100)
    tiers: list[Literal["T1", "T2", "T3"]] = Field(default_factory=lambda: ["T1", "T2"])
    limit: int = Field(default=2000, ge=1, le=10_000)


def _types() -> dict[str, dict[str, Any]]:
    out = {
        k: {"name": v["name"], "config": v["config"], "required": v["required"], "secrets": v["secrets"],
            "required_secrets": v.get("required_secrets", []), "capabilities": sorted(v["cls"].capabilities)}
        for k, v in CONNECTOR_SPECS.items()
    }
    out.update(INBOUND_TYPES)
    return out


def _serialize(row: IntegrationConnector, queue: dict[str, int] | None = None) -> dict[str, Any]:
    secret_keys = sorted(unseal(row.secret_ciphertext).keys()) if row.secret_ciphertext else []
    return {
        "id": row.id, "connector_type": row.connector_type, "name": row.name, "enabled": row.enabled,
        "forward_alerts": row.forward_alerts, "min_severity": row.min_severity,
        "config": json.loads(row.config_json or "{}"),
        "secrets_configured": secret_keys,  # never the values
        "taxii_token_configured": bool(row.access_token_hash),
        "last_status": row.last_status, "last_error": row.last_error,
        "last_dispatch_at": row.last_dispatch_at.isoformat() if row.last_dispatch_at else None,
        "queue": queue or {"pending": 0, "delivered": 0, "dead": 0},
        "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat(),
    }


def _validate(connector_type: str, config: dict[str, Any], secrets: dict[str, str]) -> None:
    if connector_type in INBOUND_TYPES:
        return
    try:
        build_connector(connector_type, config, secrets, allow_private=settings.allow_private_integration_targets)
    except ConnectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _get(db: Session, principal: Principal, connector_id: str) -> IntegrationConnector:
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(IntegrationConnector).where(
        IntegrationConnector.id == connector_id, IntegrationConnector.tenant_id == principal.tenant_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Connector not found.")
    return row


def _audit(db: Session, principal: Principal, action: str, row: IntegrationConnector, details: dict[str, Any]) -> None:
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action=action, resource_type="integration_connector", resource_id=row.id, details=details)


def _require_capability(row: IntegrationConnector, capability: str) -> None:
    spec = CONNECTOR_SPECS.get(row.connector_type)
    if spec is None or capability not in spec["cls"].capabilities:
        raise HTTPException(status_code=400, detail=f"Connector type '{row.connector_type}' does not support {capability}.")


@router.get("/types")
def connector_types(principal: Principal = Depends(get_current_principal)):
    return _types()


@router.get("")
def list_connectors(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(IntegrationConnector).where(IntegrationConnector.tenant_id == principal.tenant_id)
                      .order_by(IntegrationConnector.created_at)).all()
    counts = delivery_counts(db, principal.tenant_id)
    return [_serialize(r, counts.get(r.id)) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_connector(
    payload: ConnectorCreate,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    if payload.connector_type not in _types():
        raise HTTPException(status_code=400, detail=f"Unknown connector type '{payload.connector_type}'.")
    _validate(payload.connector_type, payload.config, payload.secrets)
    set_tenant_rls_context(db, principal.tenant_id)

    issued_token: str | None = None
    row = IntegrationConnector(
        tenant_id=principal.tenant_id, connector_type=payload.connector_type, name=payload.name,
        enabled=payload.enabled, forward_alerts=payload.forward_alerts and payload.connector_type not in INBOUND_TYPES,
        min_severity=payload.min_severity, config_json=json.dumps(payload.config), secret_ciphertext=seal(payload.secrets),
        created_by=principal.user_id,
    )
    if payload.connector_type == "taxii_server":
        issued_token = "dctx_" + pysecrets.token_urlsafe(32)
        row.access_token_hash = token_digest(issued_token)
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A connector with this name already exists.") from exc
    _audit(db, principal, "connectors.created", row, {"type": row.connector_type, "name": row.name})
    db.commit()
    out = _serialize(row)
    if issued_token:
        out["taxii"] = {
            "discovery_url": "/taxii2/", "api_root": "/taxii2/api/", "username": principal.tenant_id,
            "password": issued_token, "note": "Shown once. Use HTTP Basic auth (username = tenant id).",
        }
    return out


@router.get("/{connector_id}")
def get_connector(connector_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    return _serialize(_get(db, principal, connector_id))


@router.patch("/{connector_id}")
def update_connector(
    connector_id: str,
    payload: ConnectorUpdate,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    row = _get(db, principal, connector_id)
    config = payload.config if payload.config is not None else json.loads(row.config_json or "{}")
    current = unseal(row.secret_ciphertext)
    if payload.secrets is not None:
        current.update(payload.secrets)
    _validate(row.connector_type, config, {k: v for k, v in current.items() if v})
    row.config_json = json.dumps(config)
    row.secret_ciphertext = seal(current)
    for attr in ("name", "enabled", "min_severity"):
        if getattr(payload, attr) is not None:
            setattr(row, attr, getattr(payload, attr))
    if payload.forward_alerts is not None and row.connector_type not in INBOUND_TYPES:
        row.forward_alerts = payload.forward_alerts
    _audit(db, principal, "connectors.updated", row, {
        "fields": sorted(k for k, v in payload.model_dump(exclude={"secrets"}).items() if v is not None),
        "secrets_changed": sorted((payload.secrets or {}).keys()),
    })
    db.commit()
    return _serialize(row)


@router.delete("/{connector_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_connector(
    connector_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    row = _get(db, principal, connector_id)
    _audit(db, principal, "connectors.deleted", row, {"type": row.connector_type, "name": row.name})
    db.delete(row)
    db.commit()


@router.post("/{connector_id}/rotate-token")
def rotate_taxii_token(
    connector_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    row = _get(db, principal, connector_id)
    if row.connector_type != "taxii_server":
        raise HTTPException(status_code=400, detail="Only TAXII server connectors have access tokens.")
    token = "dctx_" + pysecrets.token_urlsafe(32)
    row.access_token_hash = token_digest(token)
    _audit(db, principal, "connectors.token_rotated", row, {})
    db.commit()
    return {"username": principal.tenant_id, "password": token, "note": "Shown once."}


@router.post("/{connector_id}/test")
async def test_connector(
    connector_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    row = _get(db, principal, connector_id)
    if row.connector_type in INBOUND_TYPES:
        return {"ok": True, "connector": row.connector_type, "detail": "Inbound TAXII server; nothing to dial."}

    async def check():
        return await instantiate(row).check()

    result, error = await run_safely(check)
    record_result(db, row, result, error)
    _audit(db, principal, "connectors.tested", row, {"ok": bool(result and result.ok)})
    db.commit()
    return result.summary() if result else {"ok": False, "connector": row.connector_type, "detail": error}


def _alert_docs(db: Session, tenant_id: str, min_severity: str, limit: int) -> list[dict[str, Any]]:
    floor = SEVERITY_RANK.get(min_severity, 2)
    allowed = [s for s, r in SEVERITY_RANK.items() if r >= floor]
    alerts = db.scalars(select(SentinelAlert).where(SentinelAlert.tenant_id == tenant_id,
                                                    SentinelAlert.severity.in_(allowed))
                        .order_by(desc(SentinelAlert.created_at)).limit(limit)).all()
    docs = []
    for a in alerts:
        ev = db.scalars(select(DeceptionEventRecord).where(
            DeceptionEventRecord.tenant_id == tenant_id, DeceptionEventRecord.session_id == a.session_id)
            .order_by(desc(DeceptionEventRecord.occurred_at)).limit(1)).first()
        meta = json.loads(ev.source_metadata_json) if ev else {}
        docs.append({
            "id": a.id, "tenant_id": a.tenant_id, "asset_id": a.asset_id, "session_id": a.session_id,
            "rule_id": a.rule_id, "title": a.title, "severity": a.severity, "risk_score": a.risk_score,
            "confidence": a.confidence, "mitre_mappings": json.loads(a.mitre_mappings_json),
            "agent_framework": a.agent_framework, "agent_attribution": json.loads(a.agent_attribution_json or "{}"),
            "explanation": a.explanation, "created_at": a.created_at.isoformat(),
            "source_ip": ev.source_ip if ev else None, "user_agent": meta.get("user_agent"),
        })
    return docs


@router.post("/{connector_id}/send-recent-alerts")
async def send_recent_alerts(
    connector_id: str,
    limit: int = Query(default=50, ge=1, le=500),
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Backfill: forward recent alerts (at or above the connector's min severity)."""
    row = _get(db, principal, connector_id)
    _require_capability(row, "alerts")
    docs = _alert_docs(db, principal.tenant_id, row.min_severity, limit)

    async def send():
        return await instantiate(row).send_alerts(docs)

    result, error = await run_safely(send)
    record_result(db, row, result, error)
    _audit(db, principal, "connectors.alerts_backfilled", row, {"count": len(docs), "ok": bool(result and result.ok)})
    db.commit()
    return result.summary() if result else {"ok": False, "connector": row.connector_type, "detail": error}


def _observed_attacker_objects(db: Session, tenant_id: str, min_risk: int, limit: int) -> list[dict[str, Any]]:
    """Source addresses of sessions whose detections reached min_risk: what actually attacked your lures."""
    risky_sessions = select(SentinelAlert.session_id).where(SentinelAlert.tenant_id == tenant_id, SentinelAlert.risk_score >= min_risk)
    rows = db.execute(
        select(DeceptionEventRecord.source_ip, func.max(SentinelAlert.risk_score), func.max(SentinelAlert.agent_framework))
        .join(SentinelAlert, (SentinelAlert.session_id == DeceptionEventRecord.session_id) & (SentinelAlert.tenant_id == tenant_id))
        .where(DeceptionEventRecord.tenant_id == tenant_id, DeceptionEventRecord.session_id.in_(risky_sessions))
        .group_by(DeceptionEventRecord.source_ip)
        .limit(limit)
    ).all()
    inds = []
    for ip, risk, framework in rows:
        if not ip or ip in {"0.0.0.0", "unknown"}:
            continue
        kind = "ipv6" if ":" in ip else "ipv4"
        inds.append({"indicator_type": kind, "value": ip, "confidence": min(1.0, (risk or 75) / 100), "source": "deception",
                     "notes": f"Attacked a DECOYNTRA lure, risk {risk}" + (f", AI agent {framework}" if framework else "")})
    return tenant_indicators_to_stix(tenant_id, inds)


@router.post("/{connector_id}/push-indicators")
async def push_indicators(
    connector_id: str,
    payload: PushIndicatorsRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    row = _get(db, principal, connector_id)
    _require_capability(row, "push_indicators")
    if payload.scope == "agent_catalog":
        objects = catalog_to_stix(default_catalog(), tiers=set(payload.tiers), limit=payload.limit)
    elif payload.scope == "observed_attackers":
        objects = _observed_attacker_objects(db, principal.tenant_id, payload.min_risk, payload.limit)
    else:
        inds = db.scalars(select(ThreatIndicatorRecord).where(ThreatIndicatorRecord.tenant_id == principal.tenant_id)
                          .limit(payload.limit)).all()
        objects = tenant_indicators_to_stix(principal.tenant_id, [
            {"indicator_type": i.indicator_type, "value": i.value, "confidence": i.confidence, "source": i.source,
             "notes": i.notes, "created_at": i.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z")} for i in inds])

    async def push():
        return await instantiate(row).push_indicators(objects)

    result, error = await run_safely(push)
    record_result(db, row, result, error)
    _audit(db, principal, "connectors.indicators_pushed", row,
           {"scope": payload.scope, "objects": len(objects), "ok": bool(result and result.ok)})
    db.commit()
    return result.summary() if result else {"ok": False, "connector": row.connector_type, "detail": error}


@router.post("/{connector_id}/pull-indicators")
async def pull_indicators(
    connector_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Pull indicators from MISP / a remote TAXII collection into this tenant's HUNT store (deduplicated)."""
    row = _get(db, principal, connector_id)
    _require_capability(row, "pull_indicators")

    async def pull():
        return await instantiate(row).pull_indicators()

    result, error = await run_safely(pull)
    added = 0
    if result and result.ok:
        existing = {(t, v) for t, v in db.execute(
            select(ThreatIndicatorRecord.indicator_type, ThreatIndicatorRecord.value)
            .where(ThreatIndicatorRecord.tenant_id == principal.tenant_id)).all()}
        for ind in result.data[:5000]:
            key = (ind["indicator_type"], ind["value"])
            if key in existing:
                continue
            existing.add(key)
            db.add(ThreatIndicatorRecord(tenant_id=principal.tenant_id, indicator_type=ind["indicator_type"],
                                         value=ind["value"], confidence=float(ind.get("confidence", 0.7)),
                                         source=f"{row.connector_type}:{row.name}"[:80], notes=ind.get("notes", "")))
            added += 1
    record_result(db, row, result, error)
    _audit(db, principal, "connectors.indicators_pulled", row, {"added": added, "ok": bool(result and result.ok)})
    db.commit()
    if not result:
        return {"ok": False, "connector": row.connector_type, "detail": error}
    return {**result.summary(), "imported": added}


@router.get("/{connector_id}/deliveries")
def list_deliveries(
    connector_id: str,
    status_filter: Literal["pending", "delivered", "dead"] | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Outbox for one connector: what is queued, what was delivered, and what gave up after all retries."""
    row = _get(db, principal, connector_id)
    stmt = select(ConnectorDelivery).where(
        ConnectorDelivery.tenant_id == principal.tenant_id, ConnectorDelivery.connector_id == row.id)
    if status_filter:
        stmt = stmt.where(ConnectorDelivery.status == status_filter)
    items = db.scalars(stmt.order_by(desc(ConnectorDelivery.created_at)).limit(limit)).all()
    out = []
    for d in items:
        payload = json.loads(d.payload_json)
        out.append({
            "id": d.id, "status": d.status, "attempts": d.attempts, "last_error": d.last_error,
            "next_attempt_at": d.next_attempt_at.isoformat() if d.status == "pending" else None,
            "created_at": d.created_at.isoformat(),
            "delivered_at": d.delivered_at.isoformat() if d.delivered_at else None,
            "alert": {k: payload.get(k) for k in ("id", "rule_id", "title", "severity", "agent_framework")},
        })
    return {"counts": delivery_counts(db, principal.tenant_id).get(row.id, {"pending": 0, "delivered": 0, "dead": 0}),
            "items": out}


@router.post("/{connector_id}/deliveries/retry")
async def retry_deliveries(
    connector_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Re-queue dead deliveries (and pull pending ones forward), then attempt them now."""
    row = _get(db, principal, connector_id)
    res = db.execute(
        update(ConnectorDelivery)
        .where(ConnectorDelivery.tenant_id == principal.tenant_id, ConnectorDelivery.connector_id == row.id,
               ConnectorDelivery.status.in_(["dead", "pending"]))
        .values(status="pending", attempts=0, next_attempt_at=utcnow())
    )
    _audit(db, principal, "connectors.deliveries_requeued", row, {"count": res.rowcount})
    db.commit()
    totals = await process_tenant(db.get_bind(), principal.tenant_id, [row.id])
    return {"requeued": res.rowcount, **totals}

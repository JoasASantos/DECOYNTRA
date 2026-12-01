"""Module 02 — SENTINEL & Telemetry query routes."""

from __future__ import annotations

import json
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionEventRecord, SentinelAlert
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import UpdateAlertRequest
from app.services.audit import record_audit_event

router = APIRouter(tags=["SENTINEL & Telemetry"])


@router.get("/telemetry/events")
def list_telemetry_events(
    severity: str | None = None,
    session_id: str | None = None,
    limit: int = 100,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    stmt = select(DeceptionEventRecord).where(DeceptionEventRecord.tenant_id == principal.tenant_id)
    if severity:
        stmt = stmt.where(DeceptionEventRecord.severity == severity)
    if session_id:
        stmt = stmt.where(DeceptionEventRecord.session_id == session_id)
    rows = db.scalars(stmt.order_by(desc(DeceptionEventRecord.occurred_at)).limit(min(limit, 500))).all()
    return [
        {
            "event_id": r.event_id,
            "asset_id": r.asset_id,
            "campaign_id": r.campaign_id,
            "session_id": r.session_id,
            "sensor_id": r.sensor_id,
            "source_ip": r.source_ip,
            "source_metadata": json.loads(r.source_metadata_json),
            "event_category": r.event_category,
            "event_action": r.event_action,
            "severity": r.severity,
            "detection_confidence": r.detection_confidence,
            "mitre_techniques": json.loads(r.mitre_techniques_json),
            "policy_decision": r.policy_decision,
            "redacted_payload": json.loads(r.redacted_payload_json),
            "agent_signature_hits": json.loads(r.signature_hits_json or "[]"),
            "occurred_at": r.occurred_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/sentinel/alerts")
def list_alerts(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(
        select(SentinelAlert).where(SentinelAlert.tenant_id == principal.tenant_id).order_by(desc(SentinelAlert.created_at)).limit(200)
    ).all()
    return [
        {
            "id": a.id,
            "asset_id": a.asset_id,
            "session_id": a.session_id,
            "rule_id": a.rule_id,
            "title": a.title,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "confidence": a.confidence,
            "observed_facts": json.loads(a.observed_facts_json),
            "inferred_objectives": json.loads(a.inferred_objectives_json),
            "mitre_mappings": json.loads(a.mitre_mappings_json),
            "explanation": a.explanation,
            "agent_framework": a.agent_framework,
            "agent_attribution": json.loads(a.agent_attribution_json or "{}") or None,
            "status": a.status,
            "analyst_notes": a.analyst_notes,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows
    ]


@router.patch("/sentinel/alerts/{alert_id}")
def update_alert(
    alert_id: str,
    payload: UpdateAlertRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    alert = db.scalars(
        select(SentinelAlert).where(SentinelAlert.id == alert_id, SentinelAlert.tenant_id == principal.tenant_id)
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    if payload.status is not None:
        alert.status = payload.status
    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="sentinel.alert.updated",
        resource_type="sentinel_alert",
        resource_id=alert.id,
        details={"status": alert.status},
    )
    db.commit()
    return {"id": alert.id, "status": alert.status, "analyst_notes": alert.analyst_notes}


@router.get("/sentinel/sessions")
def list_sessions(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    events = db.scalars(
        select(DeceptionEventRecord)
        .where(DeceptionEventRecord.tenant_id == principal.tenant_id)
        .order_by(desc(DeceptionEventRecord.occurred_at))
        .limit(500)
    ).all()
    alerts = db.scalars(select(SentinelAlert).where(SentinelAlert.tenant_id == principal.tenant_id)).all()

    grouped: dict[str, list[DeceptionEventRecord]] = defaultdict(list)
    for ev in events:
        grouped[ev.session_id].append(ev)

    alerts_by_session: dict[str, list[SentinelAlert]] = defaultdict(list)
    for al in alerts:
        alerts_by_session[al.session_id].append(al)

    sessions = []
    for sid, evs in grouped.items():
        sess_alerts = alerts_by_session.get(sid, [])
        max_risk = max((a.risk_score for a in sess_alerts), default=20)
        techniques = sorted({t for ev in evs for t in json.loads(ev.mitre_techniques_json)})
        sessions.append({
            "session_id": sid,
            "event_count": len(evs),
            "alert_count": len(sess_alerts),
            "max_risk_score": max_risk,
            "source_ips": sorted({ev.source_ip for ev in evs}),
            "mitre_techniques": techniques,
            "first_seen": min(ev.occurred_at for ev in evs).isoformat(),
            "last_seen": max(ev.occurred_at for ev in evs).isoformat(),
        })
    sessions.sort(key=lambda s: s["max_risk_score"], reverse=True)
    return sessions

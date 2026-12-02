"""Module 02 — SENTINEL & Telemetry query routes."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionAsset, DeceptionEventRecord, SentinelAlert, SessionProfile
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import UpdateAlertRequest
from app.services.adaptation import recommend
from app.services.audit import record_audit_event
from app.services.behavior_profiles import serialize as serialize_profile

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
    profiles = {p.session_id: serialize_profile(p) for p in db.scalars(select(SessionProfile).where(
        SessionProfile.tenant_id == principal.tenant_id, SessionProfile.session_id.in_({a.session_id for a in rows}))).all()}
    lures = {a.id: {"id": a.id, "name": a.name, "counter_agent": json.loads(a.config_json or "{}").get("counter_agent")}
             for a in db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == principal.tenant_id)).all()}
    out = []
    for a in rows:
        base = {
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
        profile = profiles.get(a.session_id)
        base["behavior"] = profile
        base["recommended_adaptations"] = recommend(base, profile, lures.get(a.asset_id))
        out.append(base)
    return out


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

    profiles = {p.session_id: serialize_profile(p) for p in db.scalars(
        select(SessionProfile).where(SessionProfile.tenant_id == principal.tenant_id)).all()}
    alerts_by_session: dict[str, list[SentinelAlert]] = defaultdict(list)
    for al in alerts:
        alerts_by_session[al.session_id].append(al)

    sessions = []
    for sid, evs in grouped.items():
        sess_alerts = alerts_by_session.get(sid, [])
        max_risk = max((a.risk_score for a in sess_alerts), default=20)
        techniques = sorted({t for ev in evs for t in json.loads(ev.mitre_techniques_json)})
        sessions.append({
            "behavior": profiles.get(sid),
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


class BehaviorFeedback(BaseModel):
    label: Literal["llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely", "inconclusive"]
    note: str = Field(default="", max_length=2000)


def _step(r: DeceptionEventRecord) -> dict:
    """One line of what the adversary did, readable without knowing the event schema."""
    p = json.loads(r.redacted_payload_json or "{}")
    ca = p.get("counter_agent") or {}
    mcp, llm = p.get("mcp") or {}, p.get("llm") or {}
    if mcp:
        kind = "mcp"
        action = f"MCP {mcp.get('method')}" + (f" → {mcp['tool']}" if mcp.get("tool") else "") + (f" → {mcp['resource']}" if mcp.get("resource") else "")
        detail = mcp.get("args_excerpt") or mcp.get("client") or ""
    elif llm:
        kind = "llm"
        action = {"models": "Listed models", "embeddings": "Requested embeddings"}.get(llm.get("api"), f"Prompted {llm.get('model', 'model')}")
        detail = llm.get("prompt_excerpt", "")
        if llm.get("intent") and llm.get("intent") != "other":
            action += f" ({llm['intent']})"
    else:
        kind = "http"
        action = f"{p.get('method', 'GET')} {p.get('path', '/')}"
        detail = ""
    return {
        "at": (r.occurred_at if r.occurred_at.tzinfo else r.occurred_at.replace(tzinfo=timezone.utc)).isoformat(),
        "kind": kind, "action": action[:200], "detail": str(detail)[:300], "severity": r.severity,
        "asset_id": r.asset_id, "followed_link": bool(ca.get("followed_link")), "tactics": ca.get("tactics") or [],
        "delay_ms": int(ca.get("delay_ms") or 0), "canaries_issued": len(ca.get("canaries_issued") or []),
        "canary_reused": bool(p.get("canary_reused")), "tools_declared": llm.get("tools_declared") or [],
    }


@router.get("/sentinel/sessions/{session_id}/timeline")
def session_timeline(session_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Ordered steps of one adversary session: requests, prompts, MCP calls, and how the fabric answered."""
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(DeceptionEventRecord).where(
        DeceptionEventRecord.tenant_id == principal.tenant_id, DeceptionEventRecord.session_id == session_id)
        .order_by(DeceptionEventRecord.occurred_at).limit(500)).all()
    if not rows:
        raise HTTPException(status_code=404, detail="Session not found.")
    steps = [_step(r) for r in rows]
    tools = [s["action"].split("→ ")[-1] for s in steps if s["kind"] == "mcp" and "tools/call" in s["action"]]
    return {
        "session_id": session_id, "steps": steps,
        "summary": {
            "steps": len(steps), "mcp_calls": sum(s["kind"] == "mcp" for s in steps), "prompts": sum(s["kind"] == "llm" and s["action"].startswith("Prompted") for s in steps),
            "tools_called": sorted(set(tools)), "followed_links": sum(s["followed_link"] for s in steps),
            "time_burned_s": round(sum(s["delay_ms"] for s in steps) / 1000, 1),
            "canaries_issued": sum(s["canaries_issued"] for s in steps), "canary_reused": any(s["canary_reused"] for s in steps),
        },
    }


@router.get("/sentinel/sessions/{session_id}/profile")
def get_session_profile(session_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == principal.tenant_id,
                                                  SessionProfile.session_id == session_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="No behaviour profile for this session yet.")
    return serialize_profile(row)


@router.post("/sentinel/sessions/{session_id}/profile/feedback")
def submit_behavior_feedback(
    session_id: str,
    payload: BehaviorFeedback,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
    db: Session = Depends(get_db),
):
    """Analyst ground truth for a session. Kept alongside the model output; it never overwrites it."""
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == principal.tenant_id,
                                                  SessionProfile.session_id == session_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="No behaviour profile for this session yet.")
    row.analyst_label, row.analyst_note, row.analyst_id = payload.label, payload.note, principal.user_id
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="sentinel.behavior.feedback", resource_type="session_profile", resource_id=row.id,
                       details={"session_id": session_id, "model_label": row.label, "analyst_label": payload.label})
    db.commit()
    return serialize_profile(row)


@router.get("/sentinel/behavior/summary")
def behavior_summary(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Distribution of session classes, plus agreement between the model and analyst labels."""
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == principal.tenant_id)).all()
    dist: dict[str, int] = defaultdict(int)
    reviewed = agree = 0
    for r in rows:
        dist[r.label] += 1
        if r.analyst_label:
            reviewed += 1
            agree += int(r.analyst_label == r.label)
    return {"sessions": len(rows), "by_label": dict(dist), "reviewed": reviewed,
            "agreement": round(agree / reviewed, 3) if reviewed else None}


@router.post("/sentinel/behavior/recompute")
def recompute_behavior(
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    """Re-profile every session (after a model version change, or to backfill sessions recorded before profiling)."""
    from app.services.behavior_profiles import refresh_profile

    set_tenant_rls_context(db, principal.tenant_id)
    sessions = db.scalars(select(DeceptionEventRecord.session_id).where(DeceptionEventRecord.tenant_id == principal.tenant_id).distinct()).all()
    labels: dict[str, int] = defaultdict(int)
    for sid in sessions[:5000]:
        labels[refresh_profile(db, principal.tenant_id, sid)["label"]] += 1
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="sentinel.behavior.recomputed", resource_type="session_profile", resource_id=principal.tenant_id,
                       details={"sessions": len(sessions), "by_label": dict(labels)})
    db.commit()
    return {"sessions": len(sessions), "by_label": dict(labels)}

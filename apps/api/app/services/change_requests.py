"""Multi-person approval of sensitive platform changes (four-eyes principle).

With a platform quorum above 1, a gated action is not executed when requested: it becomes a change request. The
requester's request counts as the first approval; other administrators approve until the quorum is reached, and only
then is the stored action executed, exactly as requested. One rejection cancels it. Requests expire after 72 hours.

Gated: turning the autopilot to auto, activating a learned model, and lowering any approval requirement (so the bar
cannot be lowered by one person). Moves in the safer direction (autopilot off, retire a model, raise a requirement,
revoke a sensor) stay immediate.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Principal
from app.db.models import ApprovalPolicy, ChangeRequest
from app.services.audit import record_audit_event

TTL = timedelta(hours=72)
RISKS = ("low", "medium", "high", "critical")
DEFAULT_REQUIRED = {"low": 1, "medium": 1, "high": 1, "critical": 1, "platform": 1}
KIND_TEXT = {"autopilot_auto": "Turn the autopilot to auto", "model_activate": "Activate a learned model",
             "approval_policy": "Lower approval requirements"}


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def required(db: Session, tenant_id: str) -> dict[str, int]:
    row = db.get(ApprovalPolicy, tenant_id)
    return {**DEFAULT_REQUIRED, **(json.loads(row.required_json) if row else {})}


def active_admins(db: Session, tenant_id: str) -> int:
    from sqlalchemy import func

    from app.db.models import User

    return db.scalar(select(func.count(User.id)).where(User.tenant_id == tenant_id, User.role == "administrator",
                                                       User.is_active.is_(True))) or 0


def save_approval_policy(db: Session, tenant_id: str, actor_id: str, actor_role: str, new: dict[str, int]) -> dict[str, int]:
    row = db.get(ApprovalPolicy, tenant_id)
    before = required(db, tenant_id)
    if row is None:
        row = ApprovalPolicy(tenant_id=tenant_id, required_json="{}")
        db.add(row)
    row.required_json, row.updated_by = json.dumps(new), actor_id
    record_audit_event(db, tenant_id=tenant_id, actor_id=actor_id, actor_role=actor_role, action="approval.policy.updated",
                       resource_type="approval_policy", resource_id=tenant_id, details={"previous": before, "current": new})
    return new


# ---------------------------------------------------------------------------------------------------------- executors
def _exec_autopilot(db: Session, tenant_id: str, p: dict[str, Any], actor_id: str, role: str) -> str:
    from app.services import autopilot

    autopilot.save_policy(db, tenant_id, actor_id, role, p["mode"], p["config"])
    return "Autopilot policy applied."


def _exec_model(db: Session, tenant_id: str, p: dict[str, Any], actor_id: str, role: str) -> str:
    from app.db.models import ModelVersion
    from app.services import learning

    mv = db.scalars(select(ModelVersion).where(ModelVersion.id == p["model_id"], ModelVersion.tenant_id == tenant_id)).first()
    if mv is None:
        raise ValueError("model no longer exists")
    learning.set_status(db, mv, "active")
    record_audit_event(db, tenant_id=tenant_id, actor_id=actor_id, actor_role=role, action="learning.model.activated",
                       resource_type="learning", resource_id=mv.id, details={"version": mv.version, "via": "change_request"})
    return f"{mv.version} is live."


def _exec_policy(db: Session, tenant_id: str, p: dict[str, Any], actor_id: str, role: str) -> str:
    save_approval_policy(db, tenant_id, actor_id, role, p["required"])
    return "Approval policy applied."


EXECUTORS: dict[str, Callable[[Session, str, dict[str, Any], str, str], str]] = {
    "autopilot_auto": _exec_autopilot, "model_activate": _exec_model, "approval_policy": _exec_policy,
}


# ------------------------------------------------------------------------------------------------------------- flow
def gate(db: Session, p: Principal, kind: str, target: str, payload: dict[str, Any], summary: str) -> ChangeRequest | None:
    """None when the platform quorum is 1 (the caller executes now); otherwise a pending change request."""
    need = required(db, p.tenant_id)["platform"]
    if need <= 1:
        return None
    dup = db.scalars(select(ChangeRequest).where(ChangeRequest.tenant_id == p.tenant_id, ChangeRequest.kind == kind,
                                                 ChangeRequest.target == target, ChangeRequest.status == "pending")).first()
    if dup is not None and _utc(dup.expires_at) > datetime.now(timezone.utc):
        raise HTTPException(status_code=409, detail="The same change is already waiting for approval.")
    now = datetime.now(timezone.utc)
    cr = ChangeRequest(tenant_id=p.tenant_id, kind=kind, target=target, summary=summary[:300], payload_json=json.dumps(payload),
                       required=need, requested_by=p.user_id, requested_by_email=p.email, expires_at=now + TTL,
                       votes_json=json.dumps([{"user_id": p.user_id, "email": p.email, "decision": "approved",
                                               "comment": "requested", "at": now.isoformat()}]))
    db.add(cr)
    db.flush()
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action="change.requested",
                       resource_type="change_request", resource_id=cr.id, details={"kind": kind, "target": target, "required": need})
    return cr


def decide(db: Session, p: Principal, cr: ChangeRequest, decision: str, comment: str = "") -> ChangeRequest:
    now = datetime.now(timezone.utc)
    if cr.status == "pending" and _utc(cr.expires_at) <= now:
        cr.status, cr.decided_at = "expired", now
    if cr.status != "pending":
        raise HTTPException(status_code=409, detail=f"This change is {cr.status}.")
    votes = json.loads(cr.votes_json)
    if decision == "rejected" and p.user_id == cr.requested_by:  # the requester may withdraw their own request
        cr.status, cr.decided_at, cr.result = "withdrawn", now, "Withdrawn by the requester."
        record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action="change.withdrawn",
                           resource_type="change_request", resource_id=cr.id, details={"kind": cr.kind})
        return cr
    if any(v["user_id"] == p.user_id for v in votes):
        raise HTTPException(status_code=409, detail="You already took part in this change; another administrator must approve it.")
    votes.append({"user_id": p.user_id, "email": p.email, "decision": decision, "comment": comment[:500], "at": now.isoformat()})
    cr.votes_json = json.dumps(votes)
    if decision == "rejected":
        cr.status, cr.decided_at = "rejected", now
    elif sum(v["decision"] == "approved" for v in votes) >= cr.required:
        try:
            cr.result = EXECUTORS[cr.kind](db, p.tenant_id, json.loads(cr.payload_json), cr.requested_by, "administrator")
            cr.status = "executed"
        except Exception as exc:  # noqa: BLE001 - recorded on the request; nothing half-applied is committed by callers
            cr.status, cr.result = "failed", str(exc)[:500]
        cr.decided_at = now
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=f"change.{decision}",
                       resource_type="change_request", resource_id=cr.id, details={"kind": cr.kind, "status": cr.status})
    return cr


def serialize(cr: ChangeRequest) -> dict[str, Any]:
    votes = json.loads(cr.votes_json)
    status = cr.status
    if status == "pending" and _utc(cr.expires_at) <= datetime.now(timezone.utc):
        status = "expired"
    return {"id": cr.id, "kind": cr.kind, "kind_text": KIND_TEXT.get(cr.kind, cr.kind), "summary": cr.summary, "status": status,
            "required": cr.required, "approvals": sum(v["decision"] == "approved" for v in votes), "votes": votes,
            "requested_by": cr.requested_by, "requested_by_email": cr.requested_by_email, "result": cr.result,
            "created_at": _utc(cr.created_at).isoformat(), "expires_at": _utc(cr.expires_at).isoformat(),
            "decided_at": _utc(cr.decided_at).isoformat() if cr.decided_at else None}

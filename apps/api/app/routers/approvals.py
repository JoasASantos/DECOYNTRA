"""Policy-validated human-in-the-loop defensive approval queue."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from pydantic import BaseModel, Field

from app.db.models import ApprovalVote, DefensiveRecommendation
from app.services import change_requests
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import ApprovalDecisionRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/approvals", tags=["Policy & Approvals"])
RISKS = ("low", "medium", "high", "critical")


def _required(db: Session, tenant_id: str) -> dict[str, int]:
    return change_requests.required(db, tenant_id)


def _votes(db: Session, tenant_id: str, ids: list[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if ids:
        for v in db.scalars(select(ApprovalVote).where(ApprovalVote.tenant_id == tenant_id, ApprovalVote.recommendation_id.in_(ids))
                            .order_by(ApprovalVote.created_at)):
            out.setdefault(v.recommendation_id, []).append({"user_id": v.user_id, "email": v.user_email, "decision": v.decision,
                                                            "comment": v.comment, "at": v.created_at.isoformat()})
    return out


class PolicyIn(BaseModel):
    low: int = Field(default=1, ge=1, le=3)
    medium: int = Field(default=1, ge=1, le=3)
    high: int = Field(default=2, ge=1, le=3)
    critical: int = Field(default=2, ge=1, le=3)
    platform: int = Field(default=1, ge=1, le=3, description="People needed for sensitive platform changes")


@router.get("/policy")
def get_policy(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    return {"required": _required(db, principal.tenant_id)}


@router.put("/policy")
def set_policy(payload: PolicyIn, response: Response, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
               db: Session = Depends(get_db)):
    """How many distinct people must approve each risk level and platform changes (administrators only).

    Raising a requirement applies at once. Lowering one is itself a platform change: with a platform quorum above 1 it
    waits for other administrators, so the bar cannot be lowered by one person.
    """
    set_tenant_rls_context(db, principal.tenant_id)
    new, before = payload.model_dump(), _required(db, principal.tenant_id)
    admins = change_requests.active_admins(db, principal.tenant_id)
    if new["platform"] > max(admins, before.get("platform", 1)):
        raise HTTPException(status_code=422, detail=f"Platform changes cannot need {new['platform']} administrators: this workspace "
                                                    f"has {admins}. Add administrators first, or nobody could approve changes.")
    lowered = [k for k, v in new.items() if v < before.get(k, 1)]
    # If the current platform quorum cannot be met (fewer active administrators), nobody could approve the change:
    # lowering applies at once instead of deadlocking the workspace.
    if lowered and admins >= before.get("platform", 1):
        cr = change_requests.gate(db, principal, "approval_policy", "policy", {"required": new},
                                  f"Lower approvals for {', '.join(lowered)}: " + ", ".join(f"{k} {before[k]}→{new[k]}" for k in lowered))
        if cr is not None:
            db.commit()
            response.status_code = 202
            return {"required": before, "change_request": change_requests.serialize(cr)}
    change_requests.save_approval_policy(db, principal.tenant_id, principal.user_id, principal.role.value, new)
    db.commit()
    return {"required": new}


@router.get("")
def list_approvals(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(
        select(DefensiveRecommendation)
        .where(DefensiveRecommendation.tenant_id == principal.tenant_id)
        .order_by(desc(DefensiveRecommendation.created_at))
        .limit(100)
    ).all()
    required = _required(db, principal.tenant_id)
    votes = _votes(db, principal.tenant_id, [r.id for r in rows])
    return [
        {
            "id": r.id,
            "source_module": r.source_module,
            "agent_name": r.agent_name,
            "action_type": r.action_type,
            "target_asset_id": r.target_asset_id,
            "title": r.title,
            "rationale": r.rationale,
            "scope": json.loads(r.scope_json),
            "preconditions": json.loads(r.preconditions_json),
            "rollback_strategy": r.rollback_strategy,
            "risk_level": r.risk_level,
            "requires_approval": r.requires_approval,
            "policy_status": r.policy_status,
            "policy_reasons": json.loads(r.policy_reasons_json),
            "approval_status": r.approval_status,
            "approved_by": r.approved_by,
            "required_approvals": required.get(r.risk_level, 1),
            "approvals": sum(1 for v in votes.get(r.id, []) if v["decision"] == "approved"),
            "votes": votes.get(r.id, []),
            "expires_at": r.expires_at.isoformat(),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/{recommendation_id}/decide")
def decide_approval(
    recommendation_id: str,
    payload: ApprovalDecisionRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    rec = db.scalars(
        select(DefensiveRecommendation).where(
            DefensiveRecommendation.id == recommendation_id,
            DefensiveRecommendation.tenant_id == principal.tenant_id,
        )
    ).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Defensive recommendation not found.")

    if rec.policy_status == "blocked" and payload.decision == "approved":
        raise HTTPException(status_code=400, detail="Cannot approve an action blocked by deterministic security policy.")
    if rec.approval_status in ("approved", "rejected"):
        raise HTTPException(status_code=409, detail=f"Already {rec.approval_status}.")
    if db.scalars(select(ApprovalVote).where(ApprovalVote.recommendation_id == rec.id, ApprovalVote.user_id == principal.user_id)).first():
        raise HTTPException(status_code=409, detail="You already decided on this action; another person must approve it.")

    db.add(ApprovalVote(tenant_id=principal.tenant_id, recommendation_id=rec.id, user_id=principal.user_id,
                        user_email=principal.email, decision=payload.decision, comment=(payload.comment or "")[:2000]))
    db.flush()
    required = _required(db, principal.tenant_id).get(rec.risk_level, 1)
    approvals = db.scalars(select(ApprovalVote).where(ApprovalVote.recommendation_id == rec.id, ApprovalVote.decision == "approved")).all()
    if payload.decision == "rejected":
        rec.approval_status = "rejected"  # one rejection is enough to stop an action
        rec.approved_by = principal.user_id
    elif len(approvals) >= required:
        rec.approval_status = "approved"
        rec.approved_by = principal.user_id  # who completed the quorum; every vote is in approval_votes
    else:
        rec.approval_status = "pending"

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action=f"approval.vote.{payload.decision}",
        resource_type="defensive_recommendation",
        resource_id=rec.id,
        details={"action_type": rec.action_type, "comment": payload.comment, "approvals": len(approvals), "required": required},
    )
    db.commit()
    return {"id": rec.id, "approval_status": rec.approval_status, "approved_by": rec.approved_by,
            "approvals": len(approvals), "required_approvals": required}

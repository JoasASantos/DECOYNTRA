"""Policy-validated human-in-the-loop defensive approval queue."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DefensiveRecommendation
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import ApprovalDecisionRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/approvals", tags=["Policy & Approvals"])


@router.get("")
def list_approvals(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(
        select(DefensiveRecommendation)
        .where(DefensiveRecommendation.tenant_id == principal.tenant_id)
        .order_by(desc(DefensiveRecommendation.created_at))
        .limit(100)
    ).all()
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

    rec.approval_status = payload.decision
    rec.approved_by = principal.user_id

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action=f"approval.{payload.decision}",
        resource_type="defensive_recommendation",
        resource_id=rec.id,
        details={"action_type": rec.action_type, "comment": payload.comment},
    )
    db.commit()
    return {"id": rec.id, "approval_status": rec.approval_status, "approved_by": rec.approved_by}

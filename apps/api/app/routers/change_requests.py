"""Sensitive platform changes waiting for more administrators (four-eyes)."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import ChangeRequest
from app.db.session import get_db, set_tenant_rls_context
from app.services import change_requests as svc

router = APIRouter(prefix="/change-requests", tags=["Policy & Approvals"])


class Decision(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str = Field(default="", max_length=500)


@router.get("")
def list_changes(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(ChangeRequest).where(ChangeRequest.tenant_id == principal.tenant_id)
                      .order_by(desc(ChangeRequest.created_at)).limit(50)).all()
    items = [svc.serialize(r) for r in rows]
    return {"items": items, "pending": sum(i["status"] == "pending" for i in items),
            "platform_required": svc.required(db, principal.tenant_id)["platform"]}


@router.post("/{change_id}/decide")
def decide(change_id: str, payload: Decision, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
           db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    cr = db.scalars(select(ChangeRequest).where(ChangeRequest.id == change_id, ChangeRequest.tenant_id == principal.tenant_id)).first()
    if cr is None:
        raise HTTPException(status_code=404, detail="Change request not found.")
    svc.decide(db, principal, cr, payload.decision, payload.comment)
    db.commit()
    return svc.serialize(cr)

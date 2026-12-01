"""Tamper-evident hash-chained audit log routes."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, get_current_principal
from app.db.models import AuditLog
from app.db.session import get_db, set_tenant_rls_context
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get("")
def list_audit_logs(limit: int = 100, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.tenant_id == principal.tenant_id)
        .order_by(desc(AuditLog.created_at))
        .limit(min(limit, 500))
    ).all()
    return [
        {
            "id": r.id,
            "actor_id": r.actor_id,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "outcome": r.outcome,
            "details": json.loads(r.details_json),
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/verify")
def verify_chain(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    valid, checked, error = verify_audit_chain(db, principal.tenant_id)
    return {"valid": valid, "entries_verified": checked, "error": error}

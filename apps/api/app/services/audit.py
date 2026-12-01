"""Tamper-evident hash-chained audit logging service."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps({"prev_hash": prev_hash, "payload": payload}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    last = db.scalars(
        select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(1)
    ).first()
    prev_hash = last.entry_hash if last else GENESIS_HASH
    details_dict = details or {}
    payload = {
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "details": details_dict,
    }
    entry_hash = compute_entry_hash(prev_hash, payload)
    row = AuditLog(
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details_json=json.dumps(details_dict),
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session, tenant_id: str) -> tuple[bool, int, str | None]:
    rows = db.scalars(
        select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
    ).all()
    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows):
        if row.prev_hash != expected_prev:
            return False, idx, f"Broken prev_hash link at entry {row.id}"
        payload = {
            "tenant_id": row.tenant_id,
            "actor_id": row.actor_id,
            "actor_role": row.actor_role,
            "action": row.action,
            "resource_type": row.resource_type,
            "resource_id": row.resource_id,
            "outcome": row.outcome,
            "details": json.loads(row.details_json),
        }
        expected_entry = compute_entry_hash(expected_prev, payload)
        if row.entry_hash != expected_entry:
            return False, idx, f"Tampered entry_hash detected at entry {row.id}"
        expected_prev = row.entry_hash
    return True, len(rows), None

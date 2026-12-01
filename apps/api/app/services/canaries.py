"""Canary token registry: remember bait handed out, and recognise it when it comes back."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CanaryToken

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def new_token() -> str:
    """Random canary in the same dctk_ format the sensor issues (so every lure recognises it)."""
    return "dctk_" + "".join(secrets.choice(ALPHABET) for _ in range(24))


def register_issued(db: Session, tenant_id: str, tokens: list[str], *, asset_id: str, session_id: str, source_ip: str) -> int:
    if not tokens:
        return 0
    known = set(db.scalars(select(CanaryToken.token).where(CanaryToken.tenant_id == tenant_id, CanaryToken.token.in_(tokens))).all())
    added = 0
    for tok in dict.fromkeys(tokens):
        if tok in known or not tok.startswith("dctk_"):
            continue
        db.add(CanaryToken(tenant_id=tenant_id, token=tok, origin_kind="session", label=f"session {session_id}",
                           asset_id=asset_id, session_id=session_id, source_ip=source_ip))
        added += 1
    return added


def resolve_hits(db: Session, tenant_id: str, hits: list[str], *, session_id: str, source_ip: str) -> list[dict[str, Any]]:
    """Match returned canaries against this tenant's registry. Unknown tokens are ignored (never cross-tenant)."""
    if not hits:
        return []
    rows = db.scalars(select(CanaryToken).where(CanaryToken.tenant_id == tenant_id, CanaryToken.token.in_(hits))).all()
    now = datetime.now(timezone.utc)
    out = []
    for row in rows:
        row.reuse_count += 1
        row.first_reuse_at = row.first_reuse_at or now
        row.last_reuse_at = now
        row.last_reuse_session = session_id
        row.last_reuse_ip = source_ip
        out.append({
            "token_id": row.id,
            "token_hint": row.token[:9] + "…",
            "origin_kind": row.origin_kind,
            "label": row.label,
            "origin_session": row.session_id,
            "origin_ip": row.source_ip,
            "placement_id": row.placement_id,
            "same_session": row.origin_kind == "session" and row.session_id == session_id,
            "same_source": row.source_ip == source_ip,
            "issued_at": row.issued_at.isoformat() if row.issued_at else None,
        })
    return out

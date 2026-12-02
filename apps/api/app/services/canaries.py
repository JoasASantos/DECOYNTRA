"""Canary token registry: remember bait handed out, and recognise it when it comes back."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from honeytokens import fingerprint, generate

from app.db.models import CanaryToken, HoneytokenFingerprint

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
    return _record_reuse(rows, session_id=session_id, source_ip=source_ip)


def resolve_fingerprints(db: Session, tenant_id: str, fps: list[str], *, session_id: str, source_ip: str) -> list[dict[str, Any]]:
    """Match credential fingerprints from the sensor against this tenant's typed honeytokens."""
    if not fps:
        return []
    ids = set(db.scalars(select(HoneytokenFingerprint.token_id).where(
        HoneytokenFingerprint.tenant_id == tenant_id, HoneytokenFingerprint.sha256.in_(fps))).all())
    if not ids:
        return []
    rows = db.scalars(select(CanaryToken).where(CanaryToken.tenant_id == tenant_id, CanaryToken.id.in_(ids))).all()
    return _record_reuse(rows, session_id=session_id, source_ip=source_ip)


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _record_reuse(rows: list[CanaryToken], *, session_id: str, source_ip: str) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    out = []
    for row in rows:
        if row.revoked_at is not None:
            continue  # retired by an operator: no longer evidence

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
            "kind": row.kind,
            "planted_in": row.planted_in,
            "expired": bool(row.expires_at and _utc(row.expires_at) < now),
        })
    return out


def create_honeytokens(
    db: Session, tenant_id: str, *, kind: str, count: int, label: str, planted_in: str, created_by: str,
    lure_url: str = "", lure_asset_id: str | None = None, username: str | None = None, prefix: str = "svc",
    expires_at: datetime | None = None, inventory_asset_id: str | None = None,
) -> list[CanaryToken]:
    out = []
    for i in range(count):
        tok = generate(kind, lure_url=lure_url, username=username, prefix=prefix)
        primary = tok["secrets"][0] if kind == "canary" else "htk_" + fingerprint(tok["secrets"][0])[:40]
        row = CanaryToken(
            tenant_id=tenant_id, token=primary, origin_kind="honeytoken", kind=kind,
            label=(f"{label} #{i + 1}" if count > 1 else label)[:255], asset_id=lure_asset_id,
            fields_json=json.dumps(tok["fields"] | {"snippet": tok["snippet"]}), planted_in=planted_in[:255],
            inventory_asset_id=inventory_asset_id, expires_at=expires_at, created_by=created_by,
        )
        db.add(row)
        db.flush()
        for secret in tok["secrets"]:
            db.add(HoneytokenFingerprint(tenant_id=tenant_id, token_id=row.id, sha256=fingerprint(secret)))
        out.append(row)
    db.flush()
    return out


def honeytoken_status(row: CanaryToken, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    if row.revoked_at:
        return "revoked"
    if row.reuse_count:
        return "triggered"
    if row.expires_at and _utc(row.expires_at) < now:
        return "expired"
    return "active"


PRIVATE_FIELDS = {"connector_id", "last_checked_epoch", "seen_event_ids", "user_name"}


def serialize_honeytoken(row: CanaryToken, lure_name: str | None = None) -> dict[str, Any]:
    fields = json.loads(row.fields_json or "{}")
    return {
        "id": row.id, "kind": row.kind, "label": row.label, "planted_in": row.planted_in,
        "provider": fields.get("provider", "synthetic"),
        "fields": {k: v for k, v in fields.items() if k not in PRIVATE_FIELDS}, "status": honeytoken_status(row),
        "lure_asset_id": row.asset_id, "lure_name": lure_name, "inventory_asset_id": row.inventory_asset_id,
        "issued_at": _utc(row.issued_at).isoformat() if row.issued_at else None,
        "expires_at": _utc(row.expires_at).isoformat() if row.expires_at else None,
        "revoked_at": _utc(row.revoked_at).isoformat() if row.revoked_at else None,
        "reuse_count": row.reuse_count,
        "last_reuse_at": _utc(row.last_reuse_at).isoformat() if row.last_reuse_at else None,
        "last_reuse_ip": row.last_reuse_ip, "last_reuse_session": row.last_reuse_session,
    }

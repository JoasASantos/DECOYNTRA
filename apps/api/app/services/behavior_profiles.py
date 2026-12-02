"""Build and persist behavioural session profiles from stored deception events."""

from __future__ import annotations

import json
from datetime import timezone
from dataclasses import asdict
from typing import Any

from sentinel.behavior import SessionEvent, classify_session
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import DeceptionEventRecord, SessionProfile

TIER_RANK = {"T1": 0, "T2": 1, "T3": 2}


def _session_event(row: DeceptionEventRecord) -> SessionEvent:
    payload = json.loads(row.redacted_payload_json or "{}")
    meta = json.loads(row.source_metadata_json or "{}")
    hits = json.loads(row.signature_hits_json or "[]")
    tiers = [h.get("tier") for h in hits if isinstance(h, dict)]
    best = min(tiers, key=lambda t: TIER_RANK.get(t, 9)) if tiers else None
    ca = payload.get("counter_agent") or {}
    headers = meta.get("headers") or {}
    occurred = row.occurred_at if row.occurred_at.tzinfo else row.occurred_at.replace(tzinfo=timezone.utc)  # SQLite drops tz
    return SessionEvent(
        occurred_at=occurred,
        method=str(payload.get("method", "GET")),
        path=str(payload.get("path", "/")),
        user_agent=str(meta.get("user_agent", "")),
        header_names=frozenset(str(k).lower() for k in headers) if isinstance(headers, dict) else frozenset(),
        best_tier=best,
        followed_link=bool(ca.get("followed_link")),
        maze_page=bool(ca.get("maze_page")),
        canary_reused=bool(payload.get("canary_reused")),
    )


def refresh_profile(db: Session, tenant_id: str, session_id: str) -> dict[str, Any]:
    rows = db.scalars(
        select(DeceptionEventRecord)
        .where(DeceptionEventRecord.tenant_id == tenant_id, DeceptionEventRecord.session_id == session_id)
        .order_by(DeceptionEventRecord.occurred_at)
        .limit(500)
    ).all()
    profile = classify_session([_session_event(r) for r in rows])
    from app.services.learning import apply_active  # local import: learning imports this module

    profile = apply_active(db, tenant_id, profile)
    row = db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == tenant_id, SessionProfile.session_id == session_id)).first()
    if row is None:
        row = SessionProfile(tenant_id=tenant_id, session_id=session_id, label=profile.label, model_version=profile.model_version)
        db.add(row)
    row.label, row.confidence = profile.label, profile.confidence
    row.scores_json = json.dumps(profile.scores)
    row.features_json = json.dumps(profile.features)
    row.evidence_json = json.dumps([asdict(e) for e in profile.evidence])
    row.sample_size, row.model_version = profile.sample_size, profile.model_version
    return serialize(row)


def serialize(row: SessionProfile | None) -> dict[str, Any] | None:
    if row is None:
        return None
    from sentinel.behavior import LABELS

    return {
        "session_id": row.session_id, "label": row.label, "label_text": LABELS.get(row.label, row.label),
        "confidence": row.confidence, "scores": json.loads(row.scores_json), "features": json.loads(row.features_json),
        "evidence": json.loads(row.evidence_json), "sample_size": row.sample_size, "model_version": row.model_version,
        "analyst_label": row.analyst_label, "analyst_note": row.analyst_note,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }

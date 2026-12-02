"""Derived event columns: what measurements and summaries need, extracted once at ingest instead of on every read."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.models import DeceptionEventRecord

DERIVED_VERSION = 2


def derive(payload: dict[str, Any], hits: list[Any]) -> dict[str, Any]:
    ca = payload.get("counter_agent") or {}
    llm, mcp = payload.get("llm") or {}, payload.get("mcp") or {}
    tiers = {h.get("tier") for h in hits if isinstance(h, dict) and h.get("tier") in ("T1", "T2", "T3")}
    out: dict[str, Any] = {
        "derived_version": DERIVED_VERSION,
        "ca_engaged": bool(ca.get("engaged")), "ca_delay_ms": int(ca.get("delay_ms") or 0),
        "ca_maze": bool(ca.get("maze_page")), "ca_followed": bool(ca.get("followed_link")),
        "ca_canaries": len(ca.get("canaries_issued") or []),
        "ca_worker": str(ca.get("worker"))[:16] if ca.get("worker") else None, "ca_diverted": bool(ca.get("diverted")), "canary_reused": bool(payload.get("canary_reused")),
        "best_tier": min(tiers) if tiers else None, "req_path": str(payload.get("path") or "/")[:255], "ai_kind": None, "ai_method": None, "ai_label": None, "ai_client": None,
    }
    if mcp:
        out.update(ai_kind="mcp", ai_method=str(mcp.get("method") or "")[:64] or None, ai_label=str(mcp.get("tool") or "")[:64] or None,
                   ai_client=str(mcp.get("client") or "")[:80] or None)
    elif llm:
        out.update(ai_kind="llm", ai_method=str(llm.get("api") or "")[:64] or None, ai_label=str(llm.get("intent") or "")[:64] or None)
    return out


def apply(record: DeceptionEventRecord) -> None:
    for k, v in derive(json.loads(record.redacted_payload_json or "{}"), json.loads(record.signature_hits_json or "[]")).items():
        setattr(record, k, v)


def backfill(db: Session, tenant_id: str | None = None, batch: int = 2000) -> int:
    """Fill derived columns for events stored before they existed. Idempotent; safe to re-run."""
    done = 0
    while True:
        stmt = (select(DeceptionEventRecord.id, DeceptionEventRecord.redacted_payload_json, DeceptionEventRecord.signature_hits_json)
                .where(DeceptionEventRecord.derived_version < DERIVED_VERSION).limit(batch))
        if tenant_id:
            stmt = stmt.where(DeceptionEventRecord.tenant_id == tenant_id)
        rows = db.execute(stmt).all()
        if not rows:
            return done
        # ORM bulk UPDATE by primary key: one executemany per batch instead of one statement per row.
        db.execute(update(DeceptionEventRecord), [{"id": rid, **derive(json.loads(payload or "{}"), json.loads(hits or "[]"))}
                                                  for rid, payload, hits in rows])
        db.flush()
        done += len(rows)

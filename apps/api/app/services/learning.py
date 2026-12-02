"""Adversarial Learning Engine service: anonymised dataset snapshots, model training, registry and live use."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from learning import CLASSES, predict, top_contributions, train_and_evaluate
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import DatasetSnapshot, DeceptionEventRecord, ModelVersion, SessionProfile

DATASET_SCHEMA = "1.0"
_ACTIVE: dict[str, tuple[str, str, dict[str, Any]] | None] = {}  # tenant -> (model id, version, model)


def _anon(tenant_id: str, value: str) -> str:
    key = hashlib.sha256(f"dataset:{settings.jwt_secret_key}:{tenant_id}".encode()).digest()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:16]


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _session_outcomes(rows: list[DeceptionEventRecord]) -> dict[str, Any]:
    tiers, intents, tools = set(), Counter(), Counter()
    out = {"engaged": False, "time_burned_s": 0.0, "maze_pages": 0, "followed_links": 0, "canaries_issued": 0,
           "canary_reused": False, "prompts": 0, "mcp_calls": 0}
    for r in rows:
        p = json.loads(r.redacted_payload_json or "{}")
        ca = p.get("counter_agent") or {}
        out["engaged"] |= bool(ca.get("engaged"))
        out["time_burned_s"] += (ca.get("delay_ms") or 0) / 1000
        out["maze_pages"] += 1 if ca.get("maze_page") else 0
        out["followed_links"] += 1 if ca.get("followed_link") else 0
        out["canaries_issued"] += len(ca.get("canaries_issued") or [])
        out["canary_reused"] |= bool(p.get("canary_reused"))
        for h in json.loads(r.signature_hits_json or "[]"):
            if isinstance(h, dict) and h.get("tier"):
                tiers.add(h["tier"])
        if p.get("llm") and p["llm"].get("intent"):
            out["prompts"] += 1
            intents[p["llm"]["intent"]] += 1
        if p.get("mcp"):
            out["mcp_calls"] += 1
            if p["mcp"].get("tool"):
                tools[p["mcp"]["tool"]] += 1
    out["time_burned_s"] = round(out["time_burned_s"], 2)
    out["best_signature_tier"] = min(tiers) if tiers else None
    out["prompt_intents"], out["mcp_tools"] = dict(intents), dict(tools)
    return out


def dataset_rows(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    """One row per profiled session. No addresses, user agents, paths, prompts or session ids: only hashed keys,
    numeric behaviour features, labels and what the deception did. Dates are truncated to the day."""
    profiles = db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == tenant_id)).all()
    events: dict[str, list[DeceptionEventRecord]] = {}
    for r in db.scalars(select(DeceptionEventRecord).where(DeceptionEventRecord.tenant_id == tenant_id)
                        .order_by(DeceptionEventRecord.occurred_at)).all():
        events.setdefault(r.session_id, []).append(r)
    out = []
    for p in profiles:
        evs = events.get(p.session_id, [])
        out.append({
            "session": _anon(tenant_id, p.session_id),
            "first_seen_day": _utc(evs[0].occurred_at).date().isoformat() if evs else None,
            "features": json.loads(p.features_json or "{}"),
            "label": p.analyst_label or p.label,
            "label_source": "analyst" if p.analyst_label else "model",
            "model_label": p.label, "model_confidence": p.confidence, "model_version": p.model_version,
            "assets_touched": len({e.asset_id for e in evs}),
            "outcomes": _session_outcomes(evs),
        })
    return out


def snapshot(db: Session, tenant_id: str, actor_id: str) -> DatasetSnapshot:
    rows = dataset_rows(db, tenant_id)
    content = "\n".join(json.dumps(r, sort_keys=True) for r in rows) + ("\n" if rows else "")
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    n_today = db.scalar(select(func.count(DatasetSnapshot.id)).where(
        DatasetSnapshot.tenant_id == tenant_id, DatasetSnapshot.version.like(f"ds-{day}-%"))) or 0
    snap = DatasetSnapshot(tenant_id=tenant_id, version=f"ds-{day}-{n_today + 1}", schema_version=DATASET_SCHEMA, rows=len(rows),
                           label_counts_json=json.dumps(Counter(f"{r['label']}:{r['label_source']}" for r in rows)),
                           sha256=hashlib.sha256(content.encode()).hexdigest(), content=content, created_by=actor_id)
    db.add(snap)
    db.flush()
    return snap


def availability(db: Session, tenant_id: str) -> dict[str, Any]:
    labelled = dict(db.execute(select(SessionProfile.analyst_label, func.count(SessionProfile.id)).where(
        SessionProfile.tenant_id == tenant_id, SessionProfile.analyst_label.in_(CLASSES)).group_by(SessionProfile.analyst_label)).all())
    profiled = db.scalar(select(func.count(SessionProfile.id)).where(SessionProfile.tenant_id == tenant_id)) or 0
    return {"profiled_sessions": profiled, "analyst_labelled": {c: labelled.get(c, 0) for c in CLASSES}}


def _real_rows(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    """Analyst-labelled sessions, with the heuristic re-run on their events for a fair comparison."""
    from sentinel.behavior import classify_session

    from app.services.behavior_profiles import _session_event

    out = []
    for p in db.scalars(select(SessionProfile).where(SessionProfile.tenant_id == tenant_id,
                                                     SessionProfile.analyst_label.in_(CLASSES))).all():
        evs = db.scalars(select(DeceptionEventRecord).where(DeceptionEventRecord.tenant_id == tenant_id,
                                                            DeceptionEventRecord.session_id == p.session_id)
                         .order_by(DeceptionEventRecord.occurred_at).limit(500)).all()
        prof = classify_session([_session_event(e) for e in evs])
        out.append({"key": f"real:{_anon(tenant_id, p.session_id)}", "features": prof.features, "label": p.analyst_label,
                    "heuristic_label": prof.label, "source": "analyst"})
    return out


def train_model(db: Session, tenant_id: str, actor_id: str, include_synthetic: bool, synthetic_seeds: int) -> dict[str, Any]:
    from proof.benchmark import BENCHMARK_VERSION, labelled_sessions

    real = _real_rows(db, tenant_id)
    synthetic = labelled_sessions(seeds=synthetic_seeds) if include_synthetic else []
    result = train_and_evaluate(real, synthetic)
    if not result["trained"]:
        return result
    n = (db.scalar(select(func.count(ModelVersion.id)).where(ModelVersion.tenant_id == tenant_id, ModelVersion.kind == "behavior")) or 0) + 1
    mv = ModelVersion(
        tenant_id=tenant_id, kind="behavior", version=f"behavior-lr-{n}", status="candidate",
        model_json=json.dumps(result["model"]), evaluation_json=json.dumps(result["evaluation"]),
        training_json=json.dumps({"train_counts": result["train_counts"], "train_sources": result["train_sources"],
                                  "synthetic": {"included": include_synthetic, "seeds": synthetic_seeds, "benchmark": BENCHMARK_VERSION}}),
        recommend=result["recommend"], reason=result["reason"], created_by=actor_id)
    db.add(mv)
    db.flush()
    return {"trained": True, "model": serialize_model(mv)}


def set_status(db: Session, mv: ModelVersion, status: str) -> None:
    if status == "active":
        for other in db.scalars(select(ModelVersion).where(ModelVersion.tenant_id == mv.tenant_id, ModelVersion.kind == mv.kind,
                                                           ModelVersion.status == "active")).all():
            other.status = "retired"
        mv.activated_at = datetime.now(timezone.utc)
    mv.status = status
    _ACTIVE.pop(mv.tenant_id, None)


def active_model(db: Session, tenant_id: str) -> tuple[str, str, dict[str, Any]] | None:
    if tenant_id not in _ACTIVE:
        mv = db.scalars(select(ModelVersion).where(ModelVersion.tenant_id == tenant_id, ModelVersion.kind == "behavior",
                                                   ModelVersion.status == "active")).first()
        _ACTIVE[tenant_id] = (mv.id, mv.version, json.loads(mv.model_json)) if mv else None
    return _ACTIVE[tenant_id]


def apply_active(db: Session, tenant_id: str, profile: Any) -> Any:
    """Replace the heuristic verdict with the active learned model's, keeping the heuristic evidence as explanation."""
    from sentinel.behavior import MIN_EVENTS, Evidence

    active = active_model(db, tenant_id)
    if active is None or profile.sample_size < MIN_EVENTS:
        return profile
    _, version, model = active
    label, conf, proba = predict(model, profile.features)
    drivers = ", ".join(f for f, w in top_contributions(model, profile.features, label) if w > 0) or "no single feature"
    note = (f"Learned model {version}: {label.replace('_', ' ')} at {round(conf * 100)}%, driven by {drivers}. "
            f"The heuristic said {profile.label.replace('_', ' ')}.")
    profile.evidence.insert(0, Evidence("learned_model", version, label, 1.0, note))
    profile.label, profile.confidence, profile.scores, profile.model_version = label, round(conf, 3), proba, version
    return profile


def serialize_model(mv: ModelVersion, full: bool = False) -> dict[str, Any]:
    ev = json.loads(mv.evaluation_json)
    out = {"id": mv.id, "version": mv.version, "status": mv.status, "recommend": mv.recommend, "reason": mv.reason,
           "training": json.loads(mv.training_json), "created_at": _utc(mv.created_at).isoformat(),
           "activated_at": _utc(mv.activated_at).isoformat() if mv.activated_at else None,
           "evaluation": ev if full else {k: ({"model": {x: v["model"][x] for x in ("n", "accuracy", "macro_f1", "abstained")},
                                               "heuristic": {x: v["heuristic"][x] for x in ("n", "accuracy", "macro_f1", "abstained")}}
                                              if isinstance(v, dict) else v) for k, v in ev.items()}}
    return out


def serialize_snapshot(s: DatasetSnapshot) -> dict[str, Any]:
    return {"id": s.id, "version": s.version, "schema_version": s.schema_version, "rows": s.rows,
            "label_counts": json.loads(s.label_counts_json), "sha256": s.sha256, "created_at": _utc(s.created_at).isoformat()}


def overview(db: Session, tenant_id: str) -> dict[str, Any]:
    snaps = db.scalars(select(DatasetSnapshot).where(DatasetSnapshot.tenant_id == tenant_id)
                       .order_by(desc(DatasetSnapshot.created_at)).limit(20)).all()
    models = db.scalars(select(ModelVersion).where(ModelVersion.tenant_id == tenant_id)
                        .order_by(desc(ModelVersion.created_at)).limit(20)).all()
    active = next((m for m in models if m.status == "active"), None)
    return {"availability": availability(db, tenant_id), "datasets": [serialize_snapshot(s) for s in snaps],
            "models": [serialize_model(m) for m in models], "active_model": active.version if active else None}

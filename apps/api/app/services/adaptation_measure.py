"""Apply deception adaptations through one audited path, then measure whether they helped.

Measurement compares the lure's behaviour in equal windows before and after the change. Metrics are normalised per
agent session because attack volume moves on its own. This is an observational comparison, not a controlled
experiment: the adversary mix can change between windows, so small samples are reported as insufficient data and
every verdict ships with that caveat.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import DeceptionAdaptation, DeceptionAsset, DeceptionEventRecord, SentinelAlert, SessionProfile
from app.services.audit import record_audit_event

AGENT_LABELS = {"llm_agent_likely", "automated_scanner"}
MIN_AGENT_SESSIONS = 2  # per window, below this the verdict is "insufficient data"
IMPROVE_THRESHOLD = 0.2  # ±20 % on the primary metric
PRIMARY = "time_burned_per_agent_session_s"
CAVEAT = "Observational before/after comparison on live traffic; the adversary mix can differ between windows."


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def apply_counter_agent(
    db: Session,
    *,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    asset: DeceptionAsset,
    config: dict[str, Any],
    source: str = "manual",
    recommendation_id: str | None = None,
    title: str = "",
    window_hours: int = 24,
) -> DeceptionAdaptation:
    """The only way a lure's counter-agent policy changes: config, runtime sync, audit and adaptation record together."""
    from app.routers.mirage import _notify_deployment_controller  # local import: router depends on this service

    cfg = json.loads(asset.config_json or "{}")
    before = cfg.get("counter_agent") or {}
    cfg["counter_agent"] = config
    asset.config_json = json.dumps(cfg)
    runtime_sync = await _notify_deployment_controller("deploy", asset) if asset.lifecycle_status == "deployed" else None
    adaptation = DeceptionAdaptation(
        tenant_id=tenant_id, asset_id=asset.id, source=source, recommendation_id=recommendation_id,
        title=title or ("Counter-agent settings changed" if source == "manual" else "Adaptation"),
        before_json=json.dumps(before), after_json=json.dumps(config), window_hours=window_hours, applied_by=actor_id,
    )
    db.add(adaptation)
    db.flush()
    record_audit_event(
        db, tenant_id=tenant_id, actor_id=actor_id, actor_role=actor_role, action="mirage.counter_agent.updated",
        resource_type="deception_asset", resource_id=asset.id,
        details={"previous": before, "current": config, "runtime_sync": runtime_sync, "adaptation_id": adaptation.id,
                 "source": source, "recommendation_id": recommendation_id},
    )
    return adaptation


async def revert(
    db: Session, a: DeceptionAdaptation, asset: DeceptionAsset, *, actor_id: str, actor_role: str, prefix: str = "Revert"
) -> DeceptionAdaptation:
    """Restore the configuration from before ``a``. The revert is itself a measured adaptation."""
    from app.schemas.contracts import CounterAgentConfig

    before = json.loads(a.before_json or "{}")
    restored = await apply_counter_agent(
        db, tenant_id=a.tenant_id, actor_id=actor_id, actor_role=actor_role, asset=asset,
        config=CounterAgentConfig(**before).model_dump(), source="revert", title=f"{prefix}: {a.title}"[:240],
        window_hours=a.window_hours,
    )
    a.reverted_at = datetime.now(timezone.utc)
    a.reverted_by_adaptation = restored.id
    return restored


def _window_metrics(rows: list[DeceptionEventRecord], alerts: list[SentinelAlert], labels: dict[str, str]) -> dict[str, float]:
    sessions: dict[str, dict[str, Any]] = defaultdict(lambda: {"requests": 0, "burned_ms": 0, "followed": 0, "agent": False})
    maze = issued = reused = 0
    for r in rows:
        payload = json.loads(r.redacted_payload_json or "{}")
        hits = json.loads(r.signature_hits_json or "[]")
        ca = payload.get("counter_agent") or {}
        s = sessions[r.session_id]
        s["requests"] += 1
        s["burned_ms"] += int(ca.get("delay_ms") or 0)
        s["followed"] += 1 if ca.get("followed_link") else 0
        if any(isinstance(h, dict) and h.get("tier") in {"T1", "T2"} for h in hits) or labels.get(r.session_id) in AGENT_LABELS:
            s["agent"] = True
        maze += 1 if ca.get("maze_page") else 0
        issued += len(ca.get("canaries_issued") or [])
        reused += 1 if payload.get("canary_reused") else 0
    agent = [s for s in sessions.values() if s["agent"]]
    n_agent = len(agent)
    per = (lambda key: round(sum(s[key] for s in agent) / n_agent, 2)) if n_agent else (lambda key: 0.0)
    return {
        "requests": float(len(rows)),
        "sessions": float(len(sessions)),
        "agent_sessions": float(n_agent),
        "time_burned_per_agent_session_s": round(per("burned_ms") / 1000, 2) if n_agent else 0.0,
        "requests_per_agent_session": per("requests"),
        "followed_links_per_agent_session": per("followed"),
        "maze_pages": float(maze),
        "canaries_issued": float(issued),
        "canary_reuses": float(reused),
        "detections": float(len(alerts)),
        "detection_rate": round(len(alerts) / len(sessions), 3) if sessions else 0.0,
    }


def _delta(before: float, after: float) -> float | None:
    if before == 0:
        return None if after == 0 else 1.0
    return round((after - before) / before, 3)


def measure(db: Session, a: DeceptionAdaptation, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    applied = _utc(a.applied_at)
    window = timedelta(hours=a.window_hours)
    end = min(now, applied + window)
    if a.reverted_at:
        end = min(end, _utc(a.reverted_at))
    elapsed = max(timedelta(0), end - applied)
    start = applied - (elapsed if elapsed > timedelta(0) else window)  # equal-length baseline

    rows = db.scalars(select(DeceptionEventRecord).where(
        DeceptionEventRecord.tenant_id == a.tenant_id, DeceptionEventRecord.asset_id == a.asset_id)).all()
    alerts = db.scalars(select(SentinelAlert).where(SentinelAlert.tenant_id == a.tenant_id, SentinelAlert.asset_id == a.asset_id)).all()
    labels = dict(db.execute(select(SessionProfile.session_id, SessionProfile.label).where(SessionProfile.tenant_id == a.tenant_id)).all())

    def in_win(dt: datetime, lo: datetime, hi: datetime) -> bool:
        return lo <= _utc(dt) < hi

    before = _window_metrics([r for r in rows if in_win(r.occurred_at, start, applied)],
                             [x for x in alerts if in_win(x.created_at, start, applied)], labels)
    after = _window_metrics([r for r in rows if in_win(r.occurred_at, applied, end + timedelta(microseconds=1))],
                            [x for x in alerts if in_win(x.created_at, applied, end + timedelta(microseconds=1))], labels)
    deltas = {k: _delta(before[k], after[k]) for k in before}

    complete = a.reverted_at is not None or now >= applied + window
    enough = before["agent_sessions"] >= MIN_AGENT_SESSIONS and after["agent_sessions"] >= MIN_AGENT_SESSIONS
    primary = deltas[PRIMARY]
    guard = deltas["detection_rate"]
    if not enough:
        verdict = "insufficient_data"
        reason = (f"Needs at least {MIN_AGENT_SESSIONS} agent sessions in each window "
                  f"(before {int(before['agent_sessions'])}, after {int(after['agent_sessions'])}).")
    elif guard is not None and guard <= -IMPROVE_THRESHOLD:
        verdict = "worse"
        reason = "Detection rate dropped after the change."
    elif primary is not None and primary >= IMPROVE_THRESHOLD:
        verdict = "improved"
        change = (f"went from 0 to {after[PRIMARY]} s" if before[PRIMARY] == 0
                  else f"rose {round(primary * 100)}% ({before[PRIMARY]} s to {after[PRIMARY]} s)")
        reason = f"Agent time burned per session {change}, with no loss in detection."
    elif primary is not None and primary <= -IMPROVE_THRESHOLD:
        verdict = "worse"
        reason = f"Agent time burned per session fell {round(-primary * 100)}%."
    else:
        verdict = "no_change"
        reason = "No meaningful difference on the primary metric."
    status = "reverted" if a.reverted_at else ("measured" if complete else "measuring")
    return {
        "status": status,
        "verdict": verdict,
        "reason": reason,
        "caveat": CAVEAT,
        "primary_metric": PRIMARY,
        "window": {"start": start.isoformat(), "applied": applied.isoformat(), "end": end.isoformat(),
                   "hours": a.window_hours, "progress": round(min(1.0, elapsed / window), 3)},
        "before": before,
        "after": after,
        "deltas": deltas,
    }


def serialize(a: DeceptionAdaptation, asset_name: str | None, measurement: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": a.id, "asset_id": a.asset_id, "asset_name": asset_name, "kind": a.kind, "source": a.source,
        "recommendation_id": a.recommendation_id, "title": a.title, "before": json.loads(a.before_json),
        "after": json.loads(a.after_json), "applied_by": a.applied_by, "applied_at": _utc(a.applied_at).isoformat(),
        "reverted_at": _utc(a.reverted_at).isoformat() if a.reverted_at else None, "measurement": measurement,
    }

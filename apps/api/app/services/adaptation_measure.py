"""Apply deception adaptations through one audited path, then measure whether they helped.

Measurement compares the lure's behaviour in equal windows before and after the change. Metrics are normalised per
agent session because attack volume moves on its own. This is an observational comparison, not a controlled
experiment: the adversary mix can change between windows, so small samples are reported as insufficient data and
every verdict ships with that caveat.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select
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


def _window_metrics(db: Session, tenant_id: str, asset_id: str, lo: datetime, hi: datetime) -> dict[str, float]:
    """Aggregate one window in SQL (indexed on tenant, asset, time): one row per session, then a few sums."""
    E = DeceptionEventRecord
    win = (E.tenant_id == tenant_id, E.asset_id == asset_id, E.occurred_at >= lo, E.occurred_at < hi)
    per_session = db.execute(
        select(E.session_id, func.count(E.id), func.coalesce(func.sum(E.ca_delay_ms), 0),
               func.sum(case((E.ca_followed, 1), else_=0)), func.max(case((E.best_tier.in_(("T1", "T2")), 1), else_=0)),
               func.sum(case((E.ca_maze, 1), else_=0)), func.coalesce(func.sum(E.ca_canaries), 0),
               func.sum(case((E.canary_reused, 1), else_=0)))
        .where(*win).group_by(E.session_id)
    ).all()
    sessions = {r[0] for r in per_session}
    labelled = set(db.scalars(select(SessionProfile.session_id).where(
        SessionProfile.tenant_id == tenant_id, SessionProfile.label.in_(AGENT_LABELS),
        SessionProfile.session_id.in_(select(E.session_id).where(*win).distinct())))) if sessions else set()
    agent = [r for r in per_session if r[4] or r[0] in labelled]
    n_agent = len(agent)
    alerts = db.scalar(select(func.count(SentinelAlert.id)).where(
        SentinelAlert.tenant_id == tenant_id, SentinelAlert.asset_id == asset_id,
        SentinelAlert.created_at >= lo, SentinelAlert.created_at < hi)) or 0

    def per(i: int) -> float:
        return round(sum(int(r[i] or 0) for r in agent) / n_agent, 2) if n_agent else 0.0

    return {
        "requests": float(sum(int(r[1]) for r in per_session)),
        "sessions": float(len(sessions)),
        "agent_sessions": float(n_agent),
        "time_burned_per_agent_session_s": round(per(2) / 1000, 2) if n_agent else 0.0,
        "requests_per_agent_session": per(1),
        "followed_links_per_agent_session": per(3),
        "maze_pages": float(sum(int(r[5] or 0) for r in per_session)),
        "canaries_issued": float(sum(int(r[6] or 0) for r in per_session)),
        "canary_reuses": float(sum(int(r[7] or 0) for r in per_session)),
        "detections": float(alerts),
        "detection_rate": round(alerts / len(sessions), 3) if sessions else 0.0,
    }


def _delta(before: float, after: float) -> float | None:
    if before == 0:
        return None if after == 0 else 1.0
    return round((after - before) / before, 3)


def measure(db: Session, a: DeceptionAdaptation, now: datetime | None = None) -> dict[str, Any]:
    """Before/after comparison. Final results (window closed or reverted) are computed once and then reused."""
    if a.measurement_json and now is None:
        cached = json.loads(a.measurement_json)
        if cached.get("status") == ("reverted" if a.reverted_at else "measured"):
            return cached
    result = _measure(db, a, now)
    if result["status"] in ("measured", "reverted"):
        a.measurement_json = json.dumps(result)
    return result


def _measure(db: Session, a: DeceptionAdaptation, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    applied = _utc(a.applied_at)
    window = timedelta(hours=a.window_hours)
    end = min(now, applied + window)
    if a.reverted_at:
        end = min(end, _utc(a.reverted_at))
    elapsed = max(timedelta(0), end - applied)
    start = applied - (elapsed if elapsed > timedelta(0) else window)  # equal-length baseline

    before = _window_metrics(db, a.tenant_id, a.asset_id, start, applied)
    after = _window_metrics(db, a.tenant_id, a.asset_id, applied, end + timedelta(microseconds=1))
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

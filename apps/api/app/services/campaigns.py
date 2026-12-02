"""Deception Campaign Manager: objective, scope, period, success criteria, lifecycle and the end-of-campaign report.

The report only states what telemetry shows. Sessions are correlated by evidence (the same session touching several
lures, or a bait issued by one lure coming back on another); nothing is attributed to a named actor. Metrics that
cannot be measured are reported as unknown, never as zero.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import DeceptionAsset, DeceptionCampaign, DeceptionEventRecord, SentinelAlert
from mirage import MirageService

REPORT_VERSION = "campaign-report-1.0"
HIGH_CONFIDENCE = 0.8

GOALS = {
    "credential_access": "Credential theft and use",
    "reconnaissance": "Reconnaissance and discovery",
    "api_abuse": "API enumeration and abuse",
    "ai_agents": "Autonomous AI agents",
    "lateral_movement": "Lateral movement",
    "data_access": "Access to sensitive data",
    "cloud": "Cloud credential and metadata abuse",
}

# metric -> (label, direction, unit). direction "min" means observed must be >= target, "max" means <= target.
METRICS: dict[str, tuple[str, str, str]] = {
    "sessions_detected": ("Adversary sessions detected", "min", "sessions"),
    "high_confidence_detections": ("High-confidence detections", "min", "detections"),
    "time_to_first_detection_hours": ("Time to first detection", "max", "hours"),
    "false_positive_rate_pct": ("False-positive rate among triaged alerts", "max", "%"),
    "lures_touched_pct": ("Lures that drew at least one session", "min", "%"),
    "zone_coverage_pct": ("Scope zones covered by a live lure", "min", "%"),
}


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _iso(dt: datetime | None) -> str | None:
    dt = _utc(dt)
    return dt.isoformat() if dt else None


def validate_criteria(criteria: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in criteria[:10]:
        metric = c.get("metric")
        if metric not in METRICS:
            raise ValueError(f"Unknown success metric '{metric}'. Use one of: {', '.join(METRICS)}.")
        target = c.get("target")
        if not isinstance(target, (int, float)) or target < 0 or (METRICS[metric][2] == "%" and target > 100):
            raise ValueError(f"Target for '{METRICS[metric][0]}' must be a non-negative number (0-100 for percentages).")
        out.append({"metric": metric, "target": float(target)})
    return out


def window(c: DeceptionCampaign, now: datetime) -> tuple[datetime, datetime]:
    start = _utc(c.launched_at) or _utc(c.starts_at) or _utc(c.created_at)
    if c.starts_at and _utc(c.starts_at) > start:
        start = _utc(c.starts_at)
    end = now
    for bound in (c.closed_at, c.ends_at):
        if bound and _utc(bound) < end:
            end = _utc(bound)
    return start, max(start, end)


def campaign_assets(db: Session, c: DeceptionCampaign) -> list[DeceptionAsset]:
    return list(db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == c.tenant_id, DeceptionAsset.campaign_id == c.id)
                           .order_by(DeceptionAsset.created_at)).all())


def build_report(db: Session, c: DeceptionCampaign, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    start, end = window(c, now)
    assets = campaign_assets(db, c)
    ids = [a.id for a in assets]
    scope = json.loads(c.scope_json or "{}")
    criteria = json.loads(c.success_criteria_json or "[]")

    events = db.execute(select(DeceptionEventRecord.asset_id, DeceptionEventRecord.session_id, DeceptionEventRecord.occurred_at,
                               DeceptionEventRecord.canary_reused, DeceptionEventRecord.ca_engaged)
                        .where(DeceptionEventRecord.tenant_id == c.tenant_id, DeceptionEventRecord.asset_id.in_(ids),
                               DeceptionEventRecord.occurred_at >= start, DeceptionEventRecord.occurred_at <= end)).all() if ids else []
    alerts = list(db.scalars(select(SentinelAlert).where(SentinelAlert.tenant_id == c.tenant_id, SentinelAlert.asset_id.in_(ids),
                                                        SentinelAlert.created_at >= start, SentinelAlert.created_at <= end)
                             .order_by(SentinelAlert.created_at)).all()) if ids else []

    sessions_by_asset: dict[str, set[str]] = {a: set() for a in ids}
    lures_by_session: dict[str, set[str]] = {}
    reused_sessions, engaged_sessions = set(), set()
    for asset_id, session_id, _, reused, engaged in events:
        sessions_by_asset.setdefault(asset_id, set()).add(session_id)
        lures_by_session.setdefault(session_id, set()).add(asset_id)
        if reused:
            reused_sessions.add(session_id)
        if engaged:
            engaged_sessions.add(session_id)
    sessions = set(lures_by_session)

    severity = Counter(a.severity for a in alerts)
    high_conf = [a for a in alerts if a.confidence >= HIGH_CONFIDENCE]
    triaged = [a for a in alerts if a.status != "open"]
    false_pos = [a for a in triaged if a.status == "false_positive"]
    first_alert = _utc(alerts[0].created_at) if alerts else None
    ttfd_h = round((first_alert - start).total_seconds() / 3600, 2) if first_alert else None
    rules = Counter((a.rule_id, a.title) for a in alerts)
    techniques: Counter[str] = Counter()
    for a in alerts:
        for m in json.loads(a.mitre_mappings_json or "[]"):
            tid = m.get("technique_id") if isinstance(m, dict) else m
            if tid:
                techniques[str(tid)] += 1
    frameworks = Counter(a.agent_framework for a in alerts if a.agent_framework)

    live_zones = {a.deployment_location for a in assets if a.lifecycle_status == "deployed"}
    all_zones = {a.deployment_location for a in assets}
    scope_zones = [z for z in scope.get("zones", []) if z]
    covered = [z for z in scope_zones if z in (live_zones if c.status == "active" else all_zones)]
    touched = [a for a in assets if sessions_by_asset.get(a.id)]

    observed: dict[str, float | None] = {
        "sessions_detected": float(len(sessions)),
        "high_confidence_detections": float(len(high_conf)),
        "time_to_first_detection_hours": ttfd_h,
        "false_positive_rate_pct": round(100 * len(false_pos) / len(triaged), 1) if triaged else None,
        "lures_touched_pct": round(100 * len(touched) / len(assets), 1) if assets else None,
        "zone_coverage_pct": round(100 * len(covered) / len(scope_zones), 1) if scope_zones else None,
    }
    running = c.status in ("active", "paused") and (c.ends_at is None or _utc(c.ends_at) > now)
    evaluated = []
    for crit in criteria:
        label, direction, unit = METRICS[crit["metric"]]
        value = observed.get(crit["metric"])
        status = "unknown" if value is None else ("met" if (value >= crit["target"] if direction == "min" else value <= crit["target"]) else "not_met")
        # A count still below target while the campaign runs can still be reached: not a failure yet.
        if status == "not_met" and running and direction == "min" and crit["metric"] not in ("lures_touched_pct", "zone_coverage_pct"):
            status = "pending"
        evaluated.append({**crit, "label": label, "direction": direction, "unit": unit, "observed": value, "status": status})

    limitations = ["Sessions are correlated by evidence on these lures only; no activity is attributed to a named actor or group."]
    if running:
        limitations.append("The campaign is still running; figures cover the period so far.")
    if len(sessions) < 5:
        limitations.append(f"Small sample: {len(sessions)} session{'s' if len(sessions) != 1 else ''}. Treat rates as indicative.")
    if alerts and not triaged:
        limitations.append("No detection was triaged, so the false-positive rate is unknown.")
    if any(a.lifecycle_status == "retired" for a in assets) and c.status != "completed":
        limitations.append("Some lures were retired during the campaign; their coverage stopped when they were retired.")
    missing = [z for z in scope_zones if z not in covered]
    if missing:
        limitations.append(f"No live lure in scope zone{'s' if len(missing) > 1 else ''}: {', '.join(missing)}.")
    if not assets:
        limitations.append("The campaign has no lures yet, so nothing could be observed.")

    multi = [s for s, lures in lures_by_session.items() if len(lures) > 1]
    effectiveness = MirageService().calculate_campaign_effectiveness(len(events), len(sessions), severity["high"] + severity["critical"])
    return {
        "report": {"version": REPORT_VERSION, "generated_at": now.isoformat(), "start": start.isoformat(), "end": end.isoformat(),
                   "final": c.status == "completed"},
        "campaign": serialize(c),
        "headline": {"lures": len(assets), "live_lures": sum(1 for a in assets if a.lifecycle_status == "deployed"),
                     "interactions": len(events), "sessions": len(sessions), "detections": len(alerts),
                     "high_confidence": len(high_conf), "effectiveness": effectiveness,
                     "time_to_first_detection_hours": ttfd_h},
        "detections": {"by_severity": {s: severity.get(s, 0) for s in ("critical", "high", "medium", "low")},
                       "triaged": len(triaged), "false_positives": len(false_pos),
                       "false_positive_rate_pct": observed["false_positive_rate_pct"]},
        "signals": {"rules": [{"rule_id": r, "title": t, "count": n} for (r, t), n in rules.most_common(8)],
                    "techniques": [{"technique_id": t, "count": n} for t, n in techniques.most_common(10)],
                    "agent_frameworks": [{"framework": f, "count": n} for f, n in frameworks.most_common(5)]},
        "correlation": {"sessions_on_multiple_lures": len(multi), "sessions_reusing_bait": len(reused_sessions),
                        "sessions_engaged_by_counter_agent": len(engaged_sessions)},
        "coverage": {"scope_zones": scope_zones, "covered_zones": covered, "missing_zones": missing,
                     "lure_zones": sorted(all_zones)},
        "lures": [{"id": a.id, "name": a.name, "template_id": a.template_id, "zone": a.deployment_location,
                   "state": a.lifecycle_status, "sessions": len(sessions_by_asset.get(a.id, ()))} for a in assets],
        "criteria": evaluated,
        "criteria_summary": {s: sum(1 for e in evaluated if e["status"] == s) for s in ("met", "not_met", "pending", "unknown")},
        "limitations": limitations,
    }


def serialize(c: DeceptionCampaign, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    return {
        "id": c.id, "tenant_id": c.tenant_id, "name": c.name, "objective": c.objective, "status": c.status, "version": c.version,
        "effectiveness_score": c.effectiveness_score, "goals": json.loads(c.goals_json or "[]"),
        "scope": json.loads(c.scope_json or "{}"), "success_criteria": json.loads(c.success_criteria_json or "[]"),
        "owner": c.owner, "starts_at": _iso(c.starts_at), "ends_at": _iso(c.ends_at), "launched_at": _iso(c.launched_at),
        "closed_at": _iso(c.closed_at), "closing_note": c.closing_note, "created_at": _iso(c.created_at),
        "period_ended": bool(c.ends_at and _utc(c.ends_at) <= now and c.status != "completed"),
    }


def summaries(db: Session, tenant_id: str, campaigns: list[DeceptionCampaign]) -> dict[str, dict[str, Any]]:
    """Light per-campaign figures for the list (all-time on each campaign's lures)."""
    ids = [c.id for c in campaigns]
    if not ids:
        return {}
    out = {i: {"lures": 0, "live_lures": 0, "interactions": 0, "sessions": 0, "detections": 0} for i in ids}
    for cid, state, n in db.execute(select(DeceptionAsset.campaign_id, DeceptionAsset.lifecycle_status, func.count(DeceptionAsset.id))
                                    .where(DeceptionAsset.tenant_id == tenant_id, DeceptionAsset.campaign_id.in_(ids))
                                    .group_by(DeceptionAsset.campaign_id, DeceptionAsset.lifecycle_status)).all():
        out[cid]["lures"] += n
        out[cid]["live_lures"] += n if state == "deployed" else 0
    for cid, n, s in db.execute(select(DeceptionAsset.campaign_id, func.count(DeceptionEventRecord.id),
                                       func.count(func.distinct(DeceptionEventRecord.session_id)))
                                .join(DeceptionAsset, DeceptionAsset.id == DeceptionEventRecord.asset_id)
                                .where(DeceptionEventRecord.tenant_id == tenant_id, DeceptionAsset.campaign_id.in_(ids))
                                .group_by(DeceptionAsset.campaign_id)).all():
        out[cid].update(interactions=n, sessions=s)
    for cid, n in db.execute(select(DeceptionAsset.campaign_id, func.count(SentinelAlert.id))
                             .join(DeceptionAsset, DeceptionAsset.id == SentinelAlert.asset_id)
                             .where(SentinelAlert.tenant_id == tenant_id, DeceptionAsset.campaign_id.in_(ids))
                             .group_by(DeceptionAsset.campaign_id)).all():
        out[cid]["detections"] = n
    return out


def default_end(days: int, start: datetime | None = None) -> datetime:
    return (start or datetime.now(timezone.utc)) + timedelta(days=days)

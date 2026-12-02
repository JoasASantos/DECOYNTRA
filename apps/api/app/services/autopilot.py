"""Autopilot: apply deception adaptations without a human in the loop, inside a policy the tenant controls.

Closes the loop observe → recommend → apply → measure → keep or revert. Only recommendations that map to a safe,
reversible change of a lure's counter-agent settings are eligible. Every decision (applied, would apply, skipped,
kept, auto-reverted) is stored with its reason, so the autopilot can always be explained and audited.

Guardrails, in the order they are checked:
- mode: ``off`` does nothing, ``dry_run`` records what it would do, ``auto`` applies;
- the recommendation type must be allowed by the policy, and the lure must not be excluded;
- the alert must meet the minimum confidence;
- a change that was ever reverted on that lure (by an operator or by the autopilot) is never re-applied;
- one automatic change per lure per cooldown, and a tenant-wide daily budget;
- when the measurement window closes, a change measured as ``worse`` is reverted automatically.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import AutopilotDecision, AutopilotPolicy, DeceptionAdaptation, DeceptionAsset, DeceptionEventRecord
from app.services.adaptation import recommend
from app.services.adaptation_measure import apply_counter_agent, measure, revert
from app.services.audit import record_audit_event

ACTOR = "autopilot"
ACTOR_ROLE = "system"
ELIGIBLE = {
    "engage-counter-agent": "Engage agents on a lure that only observes",
    "engage-on-behaviour": "Also engage agents with no known fingerprint",
    "enable-maze": "Turn on the maze for wide scanners",
}
DEFAULTS: dict[str, Any] = {
    "allowed": sorted(ELIGIBLE),
    "min_confidence": 0.7,
    "cooldown_hours": 24,
    "daily_budget": 5,
    "auto_revert_on_worse": True,
    "window_hours": 24,
    "excluded_asset_ids": [],
    # Automatic containment of offensive agents (edge block list / EDR IOCs). Off until enabled.
    "contain": {"enabled": False, "on_canary_reuse": True, "on_honeytoken": True, "after_engaged_minutes": 0,
                "connector_ids": [], "allowlist": [], "block_non_global": False, "daily_cap": 10},
}
LABELS = {**ELIGIBLE, "contain-agent": "Contain an offensive agent"}
CONTAIN_RULES = {"SENTINEL-CANARY-001": "on_canary_reuse", "SENTINEL-CANARY-002": "on_honeytoken", "SENTINEL-CANARY-004": "on_honeytoken"}
SKIP_DEDUP = timedelta(hours=1)  # one identical "skipped" record per lure, recommendation and reason per hour


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load_policy(db: Session, tenant_id: str) -> dict[str, Any]:
    row = db.get(AutopilotPolicy, tenant_id)
    stored = json.loads(row.config_json or "{}") if row else {}
    cfg = {**DEFAULTS, **stored, "contain": {**DEFAULTS["contain"], **(stored.get("contain") or {})}}
    return {"mode": row.mode if row else "off", **cfg,
            "updated_by": row.updated_by if row else None,
            "updated_at": _utc(row.updated_at).isoformat() if row else None}


def save_policy(db: Session, tenant_id: str, actor_id: str, actor_role: str, mode: str, config: dict[str, Any]) -> dict[str, Any]:
    row = db.get(AutopilotPolicy, tenant_id)
    previous = load_policy(db, tenant_id)
    clean = {k: config[k] for k in DEFAULTS if k in config}
    clean["allowed"] = [r for r in clean.get("allowed", DEFAULTS["allowed"]) if r in ELIGIBLE]
    clean["contain"] = {**DEFAULTS["contain"], **{k: v for k, v in (config.get("contain") or previous["contain"]).items()
                                                  if k in DEFAULTS["contain"]}}
    if row is None:
        row = AutopilotPolicy(tenant_id=tenant_id)
        db.add(row)
    row.mode, row.config_json, row.updated_by = mode, json.dumps(clean), actor_id
    db.flush()
    record_audit_event(db, tenant_id=tenant_id, actor_id=actor_id, actor_role=actor_role, action="autopilot.policy.updated",
                       resource_type="autopilot_policy", resource_id=tenant_id,
                       details={"previous": {k: previous[k] for k in ("mode", *DEFAULTS)}, "current": {"mode": mode, **clean}})
    return load_policy(db, tenant_id)


def _record(db: Session, tenant_id: str, asset_id: str, rec_id: str, decision: str, reason: str,
            alert_id: str | None = None, adaptation_id: str | None = None) -> AutopilotDecision | None:
    if decision == "skipped":
        since = datetime.now(timezone.utc) - SKIP_DEDUP
        dup = db.scalar(select(func.count(AutopilotDecision.id)).where(
            AutopilotDecision.tenant_id == tenant_id, AutopilotDecision.asset_id == asset_id,
            AutopilotDecision.recommendation_id == rec_id, AutopilotDecision.decision == "skipped",
            AutopilotDecision.reason == reason, AutopilotDecision.created_at >= since))
        if dup:
            return None
    d = AutopilotDecision(tenant_id=tenant_id, asset_id=asset_id, alert_id=alert_id, recommendation_id=rec_id,
                          decision=decision, reason=reason, adaptation_id=adaptation_id)
    db.add(d)
    db.flush()
    return d


def _gate(db: Session, policy: dict[str, Any], tenant_id: str, asset_id: str, rec_id: str, confidence: float) -> str | None:
    """Return why the recommendation must not be applied automatically, or None when it may be."""
    if rec_id not in policy["allowed"]:
        return "This type of change is not allowed by the autopilot policy."
    if asset_id in policy["excluded_asset_ids"]:
        return "This lure is excluded from the autopilot."
    if confidence < float(policy["min_confidence"]):
        return f"Detection confidence {round(confidence * 100)}% is below the policy minimum of {round(float(policy['min_confidence']) * 100)}%."
    reverted = db.scalar(select(func.count(DeceptionAdaptation.id)).where(
        DeceptionAdaptation.tenant_id == tenant_id, DeceptionAdaptation.asset_id == asset_id,
        DeceptionAdaptation.recommendation_id == rec_id, DeceptionAdaptation.reverted_at.is_not(None)))
    if reverted:
        return "This change was reverted on this lure before; the autopilot does not re-apply reverted changes."
    now = datetime.now(timezone.utc)
    recent = db.scalar(select(func.count(DeceptionAdaptation.id)).where(
        DeceptionAdaptation.tenant_id == tenant_id, DeceptionAdaptation.asset_id == asset_id,
        DeceptionAdaptation.source == "auto",
        DeceptionAdaptation.applied_at >= now - timedelta(hours=int(policy["cooldown_hours"]))))
    if recent:
        return f"The autopilot already changed this lure in the last {policy['cooldown_hours']} h (cooldown)."
    today = db.scalar(select(func.count(DeceptionAdaptation.id)).where(
        DeceptionAdaptation.tenant_id == tenant_id, DeceptionAdaptation.source == "auto",
        DeceptionAdaptation.applied_at >= now - timedelta(hours=24)))
    if today >= int(policy["daily_budget"]):
        return f"Daily budget of {policy['daily_budget']} automatic changes reached."
    return None


async def on_alert(db: Session, tenant_id: str, alert: dict[str, Any], behavior: dict[str, Any] | None,
                   asset: DeceptionAsset) -> list[dict[str, Any]]:
    """Called for every new detection. Returns the decisions taken (empty when the autopilot is off)."""
    policy = load_policy(db, tenant_id)
    if policy["mode"] == "off":
        return []
    lure = {"id": asset.id, "name": asset.name, "counter_agent": json.loads(asset.config_json or "{}").get("counter_agent")}
    out: list[dict[str, Any]] = []
    for rec in recommend(alert, behavior, lure):
        action = rec.get("action") or {}
        if action.get("type") != "set_counter_agent" or rec["id"] not in ELIGIBLE:
            continue
        why_not = _gate(db, policy, tenant_id, asset.id, rec["id"], float(alert.get("confidence") or 0))
        if why_not:
            d = _record(db, tenant_id, asset.id, rec["id"], "skipped", why_not, alert.get("id"))
        elif policy["mode"] == "dry_run":
            d = _record(db, tenant_id, asset.id, rec["id"], "would_apply",
                        f"Dry run: would have applied “{rec['title']}”. {rec['rationale']}", alert.get("id"))
        else:
            a = await apply_counter_agent(
                db, tenant_id=tenant_id, actor_id=ACTOR, actor_role=ACTOR_ROLE, asset=asset, config=action["config"],
                source="auto", recommendation_id=rec["id"], title=rec["title"], window_hours=int(policy["window_hours"]))
            d = _record(db, tenant_id, asset.id, rec["id"], "applied",
                        f"Applied after {alert.get('rule_id')} ({round(float(alert.get('confidence') or 0) * 100)}% confidence). "
                        f"{rec['rationale']}", alert.get("id"), a.id)
            # Refresh the lure view so a second recommendation on the same alert sees the new settings.
            lure["counter_agent"] = action["config"]
        if d is not None:
            out.append(serialize_decision(d, asset.name))
    return out


async def enforce_guardrails(db: Session, tenant_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """Settle automatic changes whose measurement window closed: keep them, or revert those measured as worse."""
    policy = load_policy(db, tenant_id)
    now = now or datetime.now(timezone.utc)
    settled = select(AutopilotDecision.adaptation_id).where(
        AutopilotDecision.tenant_id == tenant_id, AutopilotDecision.decision.in_(["kept", "auto_reverted"]))
    pending = db.scalars(select(DeceptionAdaptation).where(
        DeceptionAdaptation.tenant_id == tenant_id, DeceptionAdaptation.source == "auto",
        DeceptionAdaptation.reverted_at.is_(None), DeceptionAdaptation.id.not_in(settled))).all()
    out: list[dict[str, Any]] = []
    for a in pending:
        if now < _utc(a.applied_at) + timedelta(hours=a.window_hours):
            continue  # still measuring; skip the measurement query on the ingestion path
        m = measure(db, a, now)
        if m["status"] != "measured":
            continue
        asset = db.get(DeceptionAsset, a.asset_id)
        if asset is None:
            continue
        if m["verdict"] == "worse" and policy["auto_revert_on_worse"]:
            await revert(db, a, asset, actor_id=ACTOR, actor_role=ACTOR_ROLE, prefix="Auto-revert")
            d = _record(db, tenant_id, a.asset_id, a.recommendation_id or "", "auto_reverted",
                        f"Measured as worse: {m['reason']} Restored the previous settings.", adaptation_id=a.id)
        else:
            note = {"improved": "Measured as improved", "no_change": "No measurable difference",
                    "insufficient_data": "Not enough agent traffic to judge", "worse": "Measured as worse (auto-revert is off)"}
            d = _record(db, tenant_id, a.asset_id, a.recommendation_id or "", "kept",
                        f"{note.get(m['verdict'], m['verdict'])}: {m['reason']} Change kept.", adaptation_id=a.id)
        if d is not None:
            out.append(serialize_decision(d, asset.name))
    return out


def serialize_decision(d: AutopilotDecision, asset_name: str | None) -> dict[str, Any]:
    return {"id": d.id, "asset_id": d.asset_id, "asset_name": asset_name, "alert_id": d.alert_id,
            "recommendation_id": d.recommendation_id, "recommendation": LABELS.get(d.recommendation_id, d.recommendation_id),
            "decision": d.decision, "reason": d.reason, "adaptation_id": d.adaptation_id,
            "created_at": _utc(d.created_at).isoformat()}


def stats(db: Session, tenant_id: str) -> dict[str, Any]:
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    rows = db.execute(select(AutopilotDecision.decision, func.count(AutopilotDecision.id)).where(
        AutopilotDecision.tenant_id == tenant_id, AutopilotDecision.created_at >= since).group_by(AutopilotDecision.decision)).all()
    applied_24h = db.scalar(select(func.count(DeceptionAdaptation.id)).where(
        DeceptionAdaptation.tenant_id == tenant_id, DeceptionAdaptation.source == "auto",
        DeceptionAdaptation.applied_at >= since)) or 0
    return {"last_24h": {k: v for k, v in rows}, "applied_24h": applied_24h}



# ------------------------------------------------------------------------------------------------ containment
async def _contain_agent(db: Session, tenant_id: str, policy: dict[str, Any], agent: dict[str, Any], asset_id: str,
                         trigger: str, alert_id: str | None = None) -> AutopilotDecision | None:
    from app.db.models import ContainmentAction
    from app.services import agents_view

    c = policy["contain"]
    if agent["status"] == "contained":
        return None
    today = db.scalar(select(func.count(ContainmentAction.id)).where(
        ContainmentAction.tenant_id == tenant_id, ContainmentAction.created_by == ACTOR,
        ContainmentAction.created_at >= datetime.now(timezone.utc) - timedelta(hours=24))) or 0
    if today >= int(c["daily_cap"]):
        return _record(db, tenant_id, asset_id, "contain-agent", "skipped",
                       f"Daily containment cap of {c['daily_cap']} reached; {agent['name']} was not contained.", alert_id)
    addresses, kept = agents_view.blockable(agent["addresses"], c["allowlist"], bool(c["block_non_global"]))
    if not addresses:
        return _record(db, tenant_id, asset_id, "contain-agent", "skipped",
                       f"{agent['name']}: no public address to block ({len(kept)} internal or allowlisted).", alert_id)
    if not c["connector_ids"]:
        return _record(db, tenant_id, asset_id, "contain-agent", "skipped",
                       "No enforcement connector chosen in the containment policy.", alert_id)
    if policy["mode"] == "dry_run":
        return _record(db, tenant_id, asset_id, "contain-agent", "would_apply",
                       f"Dry run: would block {len(addresses)} address(es) of {agent['name']} ({trigger}).", alert_id)
    res = await agents_view.contain(db, tenant_id, agent, addresses, c["connector_ids"], ACTOR)
    record_audit_event(db, tenant_id=tenant_id, actor_id=ACTOR, actor_role=ACTOR_ROLE,
                       action="agent.contained" if res["ok"] else "agent.contain_failed", resource_type="offensive_agent",
                       resource_id=agent["key"], details={"trigger": trigger, "addresses": addresses, "kept": kept, "results": res["results"]})
    targets = ", ".join(r.get("name", "?") for r in res["results"] if r["ok"]) or "no connector"
    return _record(db, tenant_id, asset_id, "contain-agent", "applied" if res["ok"] else "skipped",
                   (f"Contained {agent['name']} after {trigger}: {len(addresses)} address(es) blocked on {targets}."
                    if res["ok"] else f"Containment of {agent['name']} failed: "
                    + "; ".join(f"{r.get('name', 'connector')}: {r['detail']}" for r in res["results"])), alert_id)


async def on_alert_contain(db: Session, tenant_id: str, alert: dict[str, Any], asset: DeceptionAsset) -> list[dict[str, Any]]:
    """Contain at once when bait is reused or a honeytoken is used (proof of theft), if the policy says so."""
    from app.services import agents_view

    policy = load_policy(db, tenant_id)
    c = policy["contain"]
    flag = CONTAIN_RULES.get(alert.get("rule_id", ""))
    if policy["mode"] == "off" or not c["enabled"] or not flag or not c[flag]:
        return []
    key = alert.get("agent_framework") or agents_view.agent_key_for_session(db, tenant_id, alert["session_id"])
    agent = next((a for a in agents_view.agents(db, tenant_id, 30) if a["key"] == key), None)
    if agent is None:
        return []
    trigger = "stolen bait was reused" if flag == "on_canary_reuse" else "a planted honeytoken was used"
    d = await _contain_agent(db, tenant_id, policy, agent, asset.id, trigger, alert.get("id"))
    return [serialize_decision(d, asset.name)] if d else []


async def contain_after_engagement(db: Session, tenant_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """Engage first, contain later: block agents still active after N minutes of engagement."""
    from app.services import agents_view

    policy = load_policy(db, tenant_id)
    c = policy["contain"]
    minutes = int(c["after_engaged_minutes"] or 0)
    if policy["mode"] == "off" or not c["enabled"] or minutes <= 0:
        return []
    now = now or datetime.now(timezone.utc)
    out = []
    for agent in agents_view.agents(db, tenant_id, 30, now):
        if agent["status"] != "active" or not agent["did"]["engaged_sessions"]:
            continue
        if datetime.fromisoformat(agent["first_seen"]) > now - timedelta(minutes=minutes):
            continue
        asset_id = db.scalar(select(DeceptionEventRecord.asset_id).where(
            DeceptionEventRecord.tenant_id == tenant_id, DeceptionEventRecord.session_id == agent["latest_session"]).limit(1))
        d = await _contain_agent(db, tenant_id, policy, agent, asset_id, f"{minutes} minutes of engagement")
        if d:
            out.append(serialize_decision(d, None))
    return out

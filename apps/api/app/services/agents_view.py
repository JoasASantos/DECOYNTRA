"""Operator view of offensive AI agents: who attacked, what they tried, what DECOYNTRA did, what to do next.

DECOYNTRA's stance against autonomous agents, in five stages:
1. Detect: lures have no legitimate users, so any touch is hostile; fingerprints name the tool, behaviour catches
   unknown agents.
2. Deceive: engaged agents are slowed (tarpit), sent into synthetic surface (maze) and steered by answers written for
   machines (AI lures), so their budget goes to fiction.
3. Poison: what they harvest is bait (session canaries, honeytokens). Reuse proves theft and links sessions and
   addresses that belong to the same operator.
4. Contain: when it is worth it, their addresses go to enforcement (edge block lists, EDR). Blocking early tells the
   agent it was caught, so the default is engage first, contain when the intel is in hand or bait is reused.
5. Fix exposure: a honeytoken used means the place that held it leaked; that is a real-world fix.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.db.models import CanaryToken, ContainmentAction, DeceptionEventRecord, SentinelAlert, SessionProfile
from app.services.reports import ATTACK

UNATTRIBUTED = "unattributed"
ACTIVE_WINDOW = timedelta(hours=1)
TACTIC_ORDER = ["Reconnaissance", "Discovery", "Initial Access", "Credential Access", "Execution", "Collection",
                "Defense Evasion", "Command and Control"]


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _agent_sessions(db: Session, tenant_id: str, since: datetime) -> dict[str, set[str]]:
    """Agent key -> sessions. Attributed by T1 fingerprints; otherwise agent-like behaviour or T2 technique markers."""
    groups: dict[str, set[str]] = defaultdict(set)
    named: dict[str, str] = {}
    for sid, fw in db.execute(select(SentinelAlert.session_id, SentinelAlert.agent_framework).where(
            SentinelAlert.tenant_id == tenant_id, SentinelAlert.created_at >= since, SentinelAlert.agent_framework.is_not(None))):
        named.setdefault(sid, fw)
    for sid, fw in named.items():
        groups[fw].add(sid)
    E = DeceptionEventRecord
    candidates = set(db.scalars(select(SessionProfile.session_id).where(
        SessionProfile.tenant_id == tenant_id, SessionProfile.label == "llm_agent_likely", SessionProfile.updated_at >= since)))
    candidates |= set(db.scalars(select(E.session_id).where(E.tenant_id == tenant_id, E.occurred_at >= since,
                                                            E.best_tier == "T2").distinct()))
    candidates |= set(db.scalars(select(E.session_id).where(E.tenant_id == tenant_id, E.occurred_at >= since,
                                                            E.ai_kind.is_not(None)).distinct()))
    for sid in candidates - set(named):
        groups[UNATTRIBUTED].add(sid)
    return groups


def agents(db: Session, tenant_id: str, days: int = 30, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    E, A = DeceptionEventRecord, SentinelAlert
    contained = defaultdict(list)
    for c in db.scalars(select(ContainmentAction).where(ContainmentAction.tenant_id == tenant_id, ContainmentAction.ok.is_(True))):
        contained[c.agent_key].append(c)
    out = []
    for key, sessions in _agent_sessions(db, tenant_id, since).items():
        sids = list(sessions)
        win = (E.tenant_id == tenant_id, E.session_id.in_(sids), E.occurred_at >= since)
        (n_req, first, last, engaged, burned, maze, canaries, reused, prompts, mcp, followed) = db.execute(select(
            func.count(E.id), func.min(E.occurred_at), func.max(E.occurred_at),
            func.count(func.distinct(case((E.ca_engaged, E.session_id), else_=None))), func.coalesce(func.sum(E.ca_delay_ms), 0),
            func.sum(case((E.ca_maze, 1), else_=0)), func.coalesce(func.sum(E.ca_canaries), 0),
            func.sum(case((E.canary_reused, 1), else_=0)), func.sum(case((E.ai_kind == "llm", 1), else_=0)),
            func.sum(case((E.ai_kind == "mcp", 1), else_=0)), func.sum(case((E.ca_followed, 1), else_=0)))
            .where(*win)).one()
        if not n_req:
            continue
        ips = sorted({ip for ip in db.scalars(select(E.source_ip).where(*win).distinct()) if ip and ip not in ("0.0.0.0", "unknown")})
        tools = sorted({t for t in db.scalars(select(E.ai_label).where(*win, E.ai_kind == "mcp", E.ai_label.is_not(None)).distinct())})
        tactics: set[str] = set()
        alerts = db.execute(select(A.mitre_mappings_json, A.rule_id, A.severity).where(
            A.tenant_id == tenant_id, A.session_id.in_(sids), A.created_at >= since)).all()
        for mitre, _, _ in alerts:
            tactics.update(ATTACK.get(t, ("", ""))[1] for t in json.loads(mitre or "[]"))
        tactics.discard("")
        tried = [t for t in TACTIC_ORDER if t in tactics]
        if prompts:
            tried.append("Used the decoy LLM")
        if mcp:
            tried.append("Called decoy MCP tools")
        honeytoken = any(r in ("SENTINEL-CANARY-002", "SENTINEL-CANARY-004") for _, r, _ in alerts)
        first, last = _utc(first), _utc(last)
        blocked = {ip for c in contained.get(key, []) if _utc(c.created_at) >= last for ip in json.loads(c.addresses_json)}
        status = "contained" if ips and set(ips) <= blocked else ("active" if now - last <= ACTIVE_WINDOW else "quiet")
        burned_s = round(int(burned or 0) / 1000, 1)
        if status == "contained":
            advice = "Contained at the edge. Lures stay engaged to catch it if it comes back from new addresses."
        elif reused or honeytoken:
            advice = f"It reused stolen bait{' from ' + str(len(ips)) + ' addresses' if len(ips) > 1 else ''}: contain it now."
        elif not engaged:
            advice = "Not engaged yet: turn counter-agent on for the lures it touches (Adaptive deception)."
        elif status == "active":
            advice = f"Being slowed down ({burned_s} s burned so far). Contain when you have the intel you need."
        else:
            advice = "Quiet. Contain its addresses if it should never come back."
        out.append({
            "key": key, "name": "Unknown AI agent (behaviour)" if key == UNATTRIBUTED else key,
            "attributed": key != UNATTRIBUTED, "sessions": len(sids), "requests": int(n_req), "addresses": ips,
            "first_seen": first.isoformat(), "last_seen": last.isoformat(), "status": status, "tried": tried, "tools_called": tools,
            "did": {"engaged_sessions": int(engaged or 0), "time_burned_s": burned_s, "maze_pages": int(maze or 0),
                    "links_followed": int(followed or 0), "canaries_issued": int(canaries or 0), "canary_reuses": int(reused or 0)},
            "honeytoken_used": honeytoken, "advice": advice,
            "latest_session": db.scalar(select(E.session_id).where(*win).order_by(E.occurred_at.desc()).limit(1)),
        })
    rank = {"active": 0, "quiet": 1, "contained": 2}

    def needs_action(a: dict[str, Any]) -> bool:
        return a["status"] != "contained" and (a["did"]["canary_reuses"] > 0 or a["honeytoken_used"])

    # Action needed first, then active, quiet, contained; most recent first inside each group.
    out.sort(key=lambda a: a["last_seen"], reverse=True)
    return sorted(out, key=lambda a: (not needs_action(a), rank[a["status"]]))


def defense(db: Session, tenant_id: str, days: int = 30) -> dict[str, Any]:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rows = agents(db, tenant_id, days)
    total_req = sum(r["requests"] for r in rows)
    fiction = sum(r["did"]["maze_pages"] for r in rows)
    honeytokens_used = db.scalar(select(func.count(CanaryToken.id)).where(
        CanaryToken.tenant_id == tenant_id, CanaryToken.origin_kind.in_(("honeytoken", "repository")),
        CanaryToken.last_reuse_at >= since)) or 0
    blocked = {ip for c in db.scalars(select(ContainmentAction).where(ContainmentAction.tenant_id == tenant_id,
                                                                     ContainmentAction.ok.is_(True), ContainmentAction.created_at >= since))
               for ip in json.loads(c.addresses_json)}
    return {
        "days": days,
        "detect": {"agents": len(rows), "sessions": sum(r["sessions"] for r in rows),
                   "attributed": sum(1 for r in rows if r["attributed"])},
        "deceive": {"engaged_sessions": sum(r["did"]["engaged_sessions"] for r in rows),
                    "time_burned_s": round(sum(r["did"]["time_burned_s"] for r in rows), 1),
                    "fiction_pct": round(fiction / total_req * 100) if total_req else 0},
        "poison": {"canaries_issued": sum(r["did"]["canaries_issued"] for r in rows),
                   "reuses": sum(r["did"]["canary_reuses"] for r in rows), "honeytokens_used": int(honeytokens_used)},
        "contain": {"agents_contained": sum(1 for r in rows if r["status"] == "contained"), "addresses_blocked": len(blocked),
                    "awaiting": sum(1 for r in rows if r["status"] != "contained" and (r["did"]["canary_reuses"] or r["honeytoken_used"]))},
        "fix": {"exposed_locations": int(honeytokens_used)},
    }

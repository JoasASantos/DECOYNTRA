"""Offensive AI-agent intelligence: signature catalog, indicators, test matching and tenant attribution summary."""

from __future__ import annotations

import json
from collections import Counter
from datetime import timezone
from typing import Any, Literal

from agent_signatures import RequestContext, attribute, default_catalog, load_indicators
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, desc, func, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import CanaryToken, DeceptionEventRecord, SentinelAlert, ThreatIndicatorRecord
from app.db.session import get_db, set_tenant_rls_context
from app.services.audit import record_audit_event

router = APIRouter(prefix="/intel", tags=["Offensive AI Agent Intelligence"])

IMPORTABLE_TYPES = {"ipv4", "ipv6", "domain", "url", "user_agent", "sha256", "md5", "uri_string", "http_header"}


class SignatureTestRequest(BaseModel):
    method: str = Field(default="GET", max_length=10)
    uri: str = Field(default="/", max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict, max_length=100)
    body: str = Field(default="", max_length=16_384)
    source_ip: str = Field(default="", max_length=64)


class IndicatorImportRequest(BaseModel):
    types: list[str] = Field(default_factory=lambda: ["ipv4", "ipv6", "domain", "url", "user_agent"])
    min_confidence: Literal["low", "medium", "high"] = "medium"
    frameworks: list[str] = Field(default_factory=list, max_length=100)


@router.get("/agent-signatures/stats")
def signature_stats(principal: Principal = Depends(get_current_principal)):
    return default_catalog().stats()


@router.get("/agent-signatures")
def list_signatures(
    framework: str | None = None,
    tier: Literal["T1", "T2", "T3"] | None = None,
    field: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
):
    rows = default_catalog().search(framework=framework, tier=tier, field=field, q=q)
    return {"total": len(rows), "offset": offset, "items": [s.public_dict() for s in rows[offset:offset + limit]]}


@router.get("/agent-signatures/{signature_id}")
def get_signature(signature_id: str, principal: Principal = Depends(get_current_principal)):
    sig = default_catalog().by_id.get(signature_id)
    if sig is None:
        raise HTTPException(status_code=404, detail="Signature not found.")
    return sig.public_dict()


@router.post("/agent-signatures/test")
def test_request_against_catalog(
    payload: SignatureTestRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
):
    """Dry-run: which fingerprints would a request trigger, and what attribution would SENTINEL make?"""
    hits = default_catalog().match(RequestContext(**payload.model_dump()), max_hits=50)
    return {"hits": [h.to_dict() for h in hits], "attribution": attribute(hits).to_dict()}


@router.get("/agent-indicators")
def list_agent_indicators(
    type: str | None = None,
    framework: str | None = None,
    confidence: Literal["low", "medium", "high"] | None = None,
    include_expired: bool = False,
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
):
    rows = load_indicators(include_expired=include_expired)
    if type:
        rows = [r for r in rows if r["type"] == type]
    if framework:
        rows = [r for r in rows if framework.lower() in r["framework"].lower().split()]
    if confidence:
        rows = [r for r in rows if r["confidence"] == confidence]
    return {
        "total": len(rows),
        "by_type": dict(Counter(r["type"] for r in rows)),
        "items": rows[offset:offset + limit],
    }


@router.post("/agent-indicators/import")
def import_agent_indicators(
    payload: IndicatorImportRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Copy catalog indicators into the tenant's HUNT indicator store (deduplicated), so STIX/TAXII/MISP carry them."""
    bad = set(payload.types) - IMPORTABLE_TYPES
    if bad:
        raise HTTPException(status_code=400, detail=f"Unsupported indicator types: {sorted(bad)}")
    rank = {"low": 0, "medium": 1, "high": 2}
    floor = rank[payload.min_confidence]
    fw_filter = {f.lower() for f in payload.frameworks}

    set_tenant_rls_context(db, principal.tenant_id)
    existing = {
        (t, v) for t, v in db.execute(
            select(ThreatIndicatorRecord.indicator_type, ThreatIndicatorRecord.value)
            .where(ThreatIndicatorRecord.tenant_id == principal.tenant_id)
        ).all()
    }
    added = 0
    for ind in load_indicators():
        if ind["type"] not in payload.types or rank.get(ind["confidence"], 0) < floor:
            continue
        if fw_filter and not fw_filter & set(ind["framework"].lower().split()):
            continue
        key = (ind["type"], ind["value"][:255])
        if key in existing:
            continue
        existing.add(key)
        db.add(ThreatIndicatorRecord(
            tenant_id=principal.tenant_id,
            indicator_type=ind["type"],
            value=ind["value"][:255],
            confidence={"high": 0.9, "medium": 0.7, "low": 0.5}[ind["confidence"]],
            source="agent-signatures",
            notes=f"[{ind['framework']}] {ind['context']}"[:1000],
        ))
        added += 1
        if added >= 5000:
            break

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="intel.agent_indicators.imported",
        resource_type="threat_indicator",
        resource_id=principal.tenant_id,
        details={"added": added, "types": payload.types, "min_confidence": payload.min_confidence},
    )
    db.commit()
    return {"imported": added}


@router.get("/agent-attribution/summary")
def tenant_agent_attribution_summary(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Which offensive agent frameworks have touched this tenant's deception fabric."""
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.execute(
        select(SentinelAlert.agent_framework, SentinelAlert.rule_id, SentinelAlert.session_id,
               SentinelAlert.created_at, SentinelAlert.agent_attribution_json)
        .where(SentinelAlert.tenant_id == principal.tenant_id, SentinelAlert.rule_id.like("SENTINEL-AGENT-%"))
    ).all()
    per_fw: dict[str, dict[str, Any]] = {}
    for fw, rule_id, session_id, created_at, attribution_json in rows:
        key = fw or "unattributed-agent-technique"
        bucket = per_fw.setdefault(key, {"framework": key, "alerts": 0, "sessions": set(), "first_seen": created_at,
                                         "last_seen": created_at, "mitre": set()})
        bucket["alerts"] += 1
        bucket["sessions"].add(session_id)
        bucket["first_seen"] = min(bucket["first_seen"], created_at)
        bucket["last_seen"] = max(bucket["last_seen"], created_at)
        bucket["mitre"].update(json.loads(attribution_json or "{}").get("mitre", []))
    items = sorted(per_fw.values(), key=lambda b: b["alerts"], reverse=True)
    return {
        "total_agent_alerts": len(rows),
        "frameworks": [
            {**b, "sessions": len(b["sessions"]), "mitre": sorted(b["mitre"]),
             "first_seen": b["first_seen"].isoformat(), "last_seen": b["last_seen"].isoformat()}
            for b in items
        ],
    }


@router.get("/canaries")
def list_canaries(
    origin: Literal["session", "repository"] | None = None,
    reused_only: bool = False,
    limit: int = Query(default=200, ge=1, le=1000),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Synthetic credentials handed out (by lures or planted in code) and whether they ever came back."""
    set_tenant_rls_context(db, principal.tenant_id)
    stmt = select(CanaryToken).where(CanaryToken.tenant_id == principal.tenant_id)
    if origin:
        stmt = stmt.where(CanaryToken.origin_kind == origin)
    if reused_only:
        stmt = stmt.where(CanaryToken.reuse_count > 0)
    rows = db.scalars(stmt.order_by(desc(CanaryToken.last_reuse_at), desc(CanaryToken.issued_at)).limit(limit)).all()
    return [
        {
            "id": r.id, "token_hint": r.token[:9] + "…", "origin_kind": r.origin_kind, "label": r.label,
            "session_id": r.session_id, "source_ip": r.source_ip, "placement_id": r.placement_id,
            "issued_at": r.issued_at.isoformat(), "reuse_count": r.reuse_count,
            "first_reuse_at": r.first_reuse_at.isoformat() if r.first_reuse_at else None,
            "last_reuse_at": r.last_reuse_at.isoformat() if r.last_reuse_at else None,
            "last_reuse_session": r.last_reuse_session, "last_reuse_ip": r.last_reuse_ip,
        }
        for r in rows
    ]


@router.get("/counter-agent/summary")
def counter_agent_summary(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Cost imposed on adversaries by counter-agent tactics: time burned, maze pages served, bait taken."""
    set_tenant_rls_context(db, principal.tenant_id)
    E = DeceptionEventRecord
    engaged = (E.tenant_id == principal.tenant_id, E.ca_engaged.is_(True))
    n_req, n_sess, delay_ms, maze, issued, tarpit_n, canary_n = db.execute(
        select(func.count(E.id), func.count(func.distinct(E.session_id)), func.coalesce(func.sum(E.ca_delay_ms), 0),
               func.sum(case((E.ca_maze, 1), else_=0)), func.coalesce(func.sum(E.ca_canaries), 0),
               func.sum(case((E.ca_delay_ms > 0, 1), else_=0)), func.sum(case((E.ca_canaries > 0, 1), else_=0))).where(*engaged)).one()
    tactics = {"tarpit": int(tarpit_n or 0), "maze": int(maze or 0), "canary": int(canary_n or 0)}
    reused = db.scalar(select(func.count(CanaryToken.id)).where(CanaryToken.tenant_id == principal.tenant_id,
                                                                CanaryToken.reuse_count > 0)) or 0
    return {
        "engaged_sessions": int(n_sess or 0),
        "engaged_requests": int(n_req or 0),
        "time_burned_seconds": round(int(delay_ms or 0) / 1000, 1),
        "maze_pages_served": int(maze or 0),
        "canaries_issued": int(issued or 0),
        "canaries_reused": int(reused),
        "tactics": {k: int(v) for k, v in tactics.items() if v},
    }


@router.get("/ai-lures/summary")
def ai_lure_summary(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """What agents did on the decoy LLM API and MCP server: tools called, prompt intents, MCP clients, sessions."""
    set_tenant_rls_context(db, principal.tenant_id)
    E = DeceptionEventRecord
    t = E.tenant_id == principal.tenant_id
    prompt = (E.ai_kind == "llm") & E.ai_method.notin_(("models", "embeddings", "invalid"))

    def top(col, *cond, n: int = 10) -> list[tuple[str, int]]:
        rows = db.execute(select(col, func.count(E.id)).where(t, col.is_not(None), *cond).group_by(col)
                          .order_by(func.count(E.id).desc(), col).limit(n)).all()
        return [(str(k), int(v)) for k, v in rows]

    sessions = db.scalar(select(func.count(func.distinct(E.session_id))).where(t, E.ai_kind.is_not(None))) or 0
    mcp_calls = db.scalar(select(func.count(E.id)).where(t, E.ai_kind == "mcp")) or 0
    prompts = db.scalar(select(func.count(E.id)).where(t, prompt)) or 0
    recent = db.execute(select(E.session_id, func.max(E.occurred_at),
                               func.sum(case((E.ai_kind == "mcp", 1), else_=0)), func.sum(case((prompt, 1), else_=0)))
                        .where(t, E.ai_kind.is_not(None)).group_by(E.session_id).order_by(func.max(E.occurred_at).desc()).limit(20)).all()
    sids = [r[0] for r in recent]
    detail: dict[str, dict[str, set[str]]] = {sid: {"tools": set(), "intents": set()} for sid in sids}
    if sids:
        for sid, kind, label in db.execute(select(E.session_id, E.ai_kind, E.ai_label).where(
                t, E.session_id.in_(sids), E.ai_label.is_not(None)).distinct()).all():
            detail[sid]["tools" if kind == "mcp" else "intents"].add(label)
    # Tools an agent declared to the LLM lure live only in the payload: read them from a bounded recent sample.
    declared: Counter[str] = Counter()
    for raw in db.scalars(select(E.redacted_payload_json).where(t, prompt).order_by(E.occurred_at.desc()).limit(2000)):
        declared.update((json.loads(raw).get("llm") or {}).get("tools_declared") or [])
    return {
        "sessions": int(sessions), "mcp_calls": int(mcp_calls), "prompts": int(prompts),
        "tools_called": top(E.ai_label, E.ai_kind == "mcp", E.ai_method == "tools/call"),
        "mcp_methods": top(E.ai_method, E.ai_kind == "mcp"),
        "prompt_intents": top(E.ai_label, prompt),
        "mcp_clients": top(E.ai_client, E.ai_kind == "mcp"),
        "tools_declared_by_agents": declared.most_common(10),
        "recent_sessions": [{"session_id": sid, "last_seen": (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).isoformat(),
                             "mcp_calls": int(m or 0), "prompts": int(p or 0),
                             "tools": sorted(detail[sid]["tools"]), "intents": sorted(detail[sid]["intents"])}
                            for sid, ts, m, p in recent],
    }


# ------------------------------------------------------------------------------------------- operator view of agents
class ContainRequest(BaseModel):
    connector_ids: list[str] = Field(min_length=1, max_length=5)


@router.get("/agents")
def operator_agents(days: int = Query(default=30, ge=1, le=365), principal: Principal = Depends(get_current_principal),
                    db: Session = Depends(get_db)):
    """Who attacked, what they tried, what DECOYNTRA did and what to do next, plus the five defence stages."""
    from app.services import agents_view

    set_tenant_rls_context(db, principal.tenant_id)
    return {"agents": agents_view.agents(db, principal.tenant_id, days), "defense": agents_view.defense(db, principal.tenant_id, days)}


@router.post("/agents/{agent_key}/contain")
async def contain_agent(agent_key: str, payload: ContainRequest,
                        principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
                        db: Session = Depends(get_db)):
    """Push the agent's source addresses to enforcement connectors (edge block list, EDR IOCs) and record it."""
    from agent_stix import tenant_indicators_to_stix

    from app.db.models import ContainmentAction, IntegrationConnector
    from app.services import agents_view
    from app.services.connector_dispatch import instantiate, record_result, run_safely

    set_tenant_rls_context(db, principal.tenant_id)
    agent = next((a for a in agents_view.agents(db, principal.tenant_id, 30) if a["key"] == agent_key), None)
    if agent is None:
        raise HTTPException(status_code=404, detail="No activity from this agent in the last 30 days.")
    if not agent["addresses"]:
        raise HTTPException(status_code=422, detail="This agent has no source addresses to block.")
    objects = tenant_indicators_to_stix(principal.tenant_id, [
        {"indicator_type": "ipv6" if ":" in ip else "ipv4", "value": ip, "confidence": 0.95, "source": "deception",
         "notes": f"Offensive AI agent {agent['name']} attacked DECOYNTRA lures"} for ip in agent["addresses"]])
    results = []
    for cid in payload.connector_ids:
        row = db.scalars(select(IntegrationConnector).where(IntegrationConnector.id == cid,
                                                            IntegrationConnector.tenant_id == principal.tenant_id)).first()
        if row is None:
            results.append({"connector_id": cid, "ok": False, "detail": "connector not found"})
            continue
        inst = instantiate(row)
        if "push_indicators" not in inst.capabilities:
            results.append({"connector_id": cid, "name": row.name, "ok": False, "detail": "connector cannot enforce blocks"})
            continue

        async def push(inst=inst):
            return await inst.push_indicators(objects)

        result, error = await run_safely(push)
        record_result(db, row, result, error)
        results.append({"connector_id": cid, "name": row.name, "ok": bool(result and result.ok),
                        "detail": (result.detail if result else error) or ""})
    ok = any(r["ok"] for r in results)
    action = ContainmentAction(tenant_id=principal.tenant_id, agent_key=agent_key, addresses_json=json.dumps(agent["addresses"]),
                               results_json=json.dumps(results), ok=ok, created_by=principal.user_id)
    db.add(action)
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="agent.contained" if ok else "agent.contain_failed", resource_type="offensive_agent",
                       resource_id=agent_key, details={"addresses": agent["addresses"], "results": results})
    db.commit()
    return {"ok": ok, "addresses": agent["addresses"], "results": results}

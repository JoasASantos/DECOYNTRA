"""Offensive AI-agent intelligence: signature catalog, indicators, test matching and tenant attribution summary."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Literal

from agent_signatures import RequestContext, attribute, default_catalog, load_indicators
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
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
    rows = db.execute(
        select(DeceptionEventRecord.session_id, DeceptionEventRecord.redacted_payload_json)
        .where(DeceptionEventRecord.tenant_id == principal.tenant_id,
               DeceptionEventRecord.redacted_payload_json.like('%"engaged": true%'))
    ).all()
    sessions: set[str] = set()
    delay_ms = maze = issued = 0
    tactics: Counter[str] = Counter()
    for sid, raw in rows:
        ca = (json.loads(raw).get("counter_agent") or {})
        if not ca.get("engaged"):
            continue
        sessions.add(sid)
        delay_ms += int(ca.get("delay_ms") or 0)
        maze += 1 if ca.get("maze_page") else 0
        issued += len(ca.get("canaries_issued") or [])
        tactics.update(ca.get("tactics") or [])
    reused = db.scalar(select(func.count(CanaryToken.id)).where(CanaryToken.tenant_id == principal.tenant_id,
                                                                CanaryToken.reuse_count > 0)) or 0
    return {
        "engaged_sessions": len(sessions),
        "engaged_requests": len(rows),
        "time_burned_seconds": round(delay_ms / 1000, 1),
        "maze_pages_served": maze,
        "canaries_issued": issued,
        "canaries_reused": int(reused),
        "tactics": dict(tactics),
    }


@router.get("/ai-lures/summary")
def ai_lure_summary(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """What agents did on the decoy LLM API and MCP server: tools called, prompt intents, MCP clients, sessions."""
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(DeceptionEventRecord).where(DeceptionEventRecord.tenant_id == principal.tenant_id)
                      .order_by(desc(DeceptionEventRecord.occurred_at)).limit(5000)).all()
    tools: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    intents: Counter[str] = Counter()
    clients: Counter[str] = Counter()
    declared: Counter[str] = Counter()
    sessions: dict[str, dict[str, Any]] = {}
    for r in rows:
        p = json.loads(r.redacted_payload_json or "{}")
        mcp, llm = p.get("mcp") or {}, p.get("llm") or {}
        if not (mcp or llm):
            continue
        s = sessions.setdefault(r.session_id, {"session_id": r.session_id, "mcp_calls": 0, "prompts": 0, "last_seen": r.occurred_at.isoformat(),
                                               "tools": set(), "intents": set()})
        if mcp:
            s["mcp_calls"] += 1
            methods[mcp.get("method", "?")] += 1
            if mcp.get("tool"):
                tools[mcp["tool"]] += 1
                s["tools"].add(mcp["tool"])
            if mcp.get("client"):
                clients[mcp["client"]] += 1
        if llm and llm.get("api") not in ("models", "embeddings", "invalid"):
            s["prompts"] += 1
            intents[llm.get("intent", "other")] += 1
            s["intents"].add(llm.get("intent", "other"))
            for t in llm.get("tools_declared") or []:
                declared[t] += 1
    top = sorted(sessions.values(), key=lambda x: x["last_seen"], reverse=True)[:20]
    for s in top:
        s["tools"], s["intents"] = sorted(s["tools"]), sorted(s["intents"])
    return {
        "sessions": len(sessions), "mcp_calls": sum(methods.values()), "prompts": sum(intents.values()),
        "tools_called": tools.most_common(10), "mcp_methods": methods.most_common(10), "prompt_intents": intents.most_common(),
        "mcp_clients": clients.most_common(10), "tools_declared_by_agents": declared.most_common(10), "recent_sessions": top,
    }

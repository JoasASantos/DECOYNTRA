"""Isolated DECOYNTRA Deception Data Plane Runtime.

Zero database/Redis credentials. Zero Docker socket access.
Captures interactions against synthetic services, redacts secrets before leaving the sensor,
and emits validated DeceptionEvent payloads to the Control Plane ingestion endpoint.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import hmac
import json
import os
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import unquote_plus
from uuid import uuid4

import httpx
from agent_signatures import RequestContext, SignatureHit, attribute, default_catalog
from agent_workers import DiversionTable, WorkerContext, choose as choose_worker, respond as worker_respond
from counter_agent import (
    CounterAgentPolicy,
    Engagement,
    SessionMemory,
    canary_for,
    find_canaries,
    maze_page,
    observe_pacing,
    plant_canary,
    should_engage,
    tarpit_delay_ms,
)
from deception_sdk import BUILTIN_TEMPLATES, route_digest
from edge_worker import EDGE_HEADER, verify as verify_edge
from ai_lures import AiContext
from ai_lures import respond as ai_respond
from honeytokens import credential_fingerprints
from sensor_auth import sign as sign_request
from event_schema import DeceptionEvent, EventCategory, Severity, redact_mapping
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from pydantic import BaseModel

SENSOR_ID = os.getenv("SENSOR_ID", "runtime-edge-01")
CONTROL_PLANE_INGEST_URL = os.getenv("CONTROL_PLANE_INGEST_URL", "http://localhost:8000/api/v1/ingest/events")
SENSOR_SHARED_SECRET = os.getenv("SENSOR_SHARED_SECRET", "dev-sensor-shared-secret-change-me")
CONTROLLER_TOKEN = os.getenv("CONTROLLER_TOKEN", "dev-controller-token-change-me")
# Enrolled sensor identity (Settings > Sensors). When set, events are signed and bound to the sensor's tenant.
SENSOR_SECRET = os.getenv("SENSOR_SECRET", "")
# Key for deterministic per-session canaries. Derived from the sensor secret unless set explicitly.
CANARY_SECRET = os.getenv("CANARY_SECRET") or hashlib.sha256(f"canary:{SENSOR_SHARED_SECRET}".encode()).hexdigest()
# Tests set this to 0 so tarpit delays are computed and reported but not actually slept.
TARPIT_SLEEP_SCALE = float(os.getenv("TARPIT_SLEEP_SCALE", "1.0"))
ENGAGEMENTS = Counter("decoyntra_runtime_counter_agent_total", "Counter-agent tactics applied", ["tactic"])
WORKER_HITS = Counter("decoyntra_runtime_worker_total", "Exploit probes answered by a payload worker", ["worker"])

RUNTIME_HITS = Counter("decoyntra_runtime_hits_total", "Total synthetic decoy interactions", ["template_id"])


class DeployedAssetRoute(BaseModel):
    asset_id: str
    tenant_id: str
    template_id: str
    endpoint_path: str
    campaign_id: str | None = None
    config_version: int = 1
    routes: dict[str, dict[str, Any]] = {}
    counter_agent: dict[str, Any] = {}
    # Key the Cloudflare edge Worker signs diverted requests with. Never returned by any endpoint.
    edge_key: str = ""


class RuntimeRegistry:
    def __init__(self) -> None:
        self.assets_by_prefix: dict[str, DeployedAssetRoute] = {}
        self.custom_emitter: Callable[[DeceptionEvent], Awaitable[None]] | None = None
        self.sessions = SessionMemory()
        self.diversions = DiversionTable()

    def register(self, route: DeployedAssetRoute) -> None:
        prefix = "/" + route.endpoint_path.strip("/")
        if not route.routes and route.template_id in BUILTIN_TEMPLATES:
            route.routes = BUILTIN_TEMPLATES[route.template_id].routes
        self.assets_by_prefix[prefix] = route

    def retire(self, asset_id: str) -> None:
        to_remove = [k for k, v in self.assets_by_prefix.items() if v.asset_id == asset_id]
        for key in to_remove:
            del self.assets_by_prefix[key]
        self.diversions.release_asset(asset_id)

    def by_asset(self, asset_id: str) -> DeployedAssetRoute | None:
        return next((r for r in self.assets_by_prefix.values() if r.asset_id == asset_id), None)

    def match(self, request_path: str) -> tuple[DeployedAssetRoute | None, str]:
        normalized = "/" + request_path.strip("/")
        best_prefix = ""
        matched: DeployedAssetRoute | None = None
        for prefix, route in self.assets_by_prefix.items():
            if normalized == prefix or normalized.startswith(prefix + "/"):
                if len(prefix) > len(best_prefix):
                    best_prefix = prefix
                    matched = route
        if matched is None:
            return None, "/"
        subpath = normalized[len(best_prefix):] or "/"
        return matched, subpath


registry = RuntimeRegistry()

app = FastAPI(
    title="DECOYNTRA Isolated Deception Runtime",
    version="0.1.0",
    description="Untrusted Data Plane service hosting synthetic decoys only.",
)


def _verify_controller(x_controller_token: str | None = Header(default=None)) -> None:
    if not x_controller_token or not hmac.compare_digest(x_controller_token, CONTROLLER_TOKEN):
        raise HTTPException(status_code=401, detail="Unauthorized deployment controller token.")


@app.get("/healthz")
def healthz():
    return {
        "status": "ok",
        "sensor_id": SENSOR_ID,
        "isolation": "deny-by-default-egress",
        "active_routes": len(registry.assets_by_prefix),
    }


@app.get("/metrics")
def metrics():
    return PlainTextResponse(generate_latest().decode("utf-8"), media_type=CONTENT_TYPE_LATEST)


@app.post("/_internal/routes")
def register_route(payload: DeployedAssetRoute, x_controller_token: str | None = Header(default=None)):
    _verify_controller(x_controller_token)
    registry.register(payload)
    return {"registered": True, "asset_id": payload.asset_id, "endpoint_path": payload.endpoint_path}


@app.get("/_internal/routes")
def list_routes(x_controller_token: str | None = Header(default=None)):
    """What this sensor serves, so the control plane can re-push lures after a restart or a missed update."""
    _verify_controller(x_controller_token)
    return [{"asset_id": r.asset_id, "tenant_id": r.tenant_id, "endpoint_path": r.endpoint_path,
             "digest": route_digest(r.template_id, r.endpoint_path, r.counter_agent, r.routes)}
            for r in registry.assets_by_prefix.values()]


@app.delete("/_internal/routes/{asset_id}")
def retire_route(asset_id: str, x_controller_token: str | None = Header(default=None)):
    _verify_controller(x_controller_token)
    registry.retire(asset_id)
    return {"retired": True, "asset_id": asset_id}


@app.get("/_internal/diversions")
def list_diversions(x_controller_token: str | None = Header(default=None)):
    """Sessions currently held in the honeypot by this sensor."""
    _verify_controller(x_controller_token)
    return registry.diversions.snapshot()


@app.delete("/_internal/diversions/{session_id}")
def release_diversion(session_id: str, x_controller_token: str | None = Header(default=None)):
    _verify_controller(x_controller_token)
    return {"released": registry.diversions.release(session_id), "session_id": session_id}


def ingest_request(event: DeceptionEvent) -> tuple[bytes, dict[str, str]]:
    """Body and headers for the control plane: signed with the sensor's own secret, or the legacy shared token."""
    body = json.dumps(event.model_dump(mode="json"), separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json"}
    if SENSOR_SECRET:
        headers.update({"X-Sensor-Id": SENSOR_ID, **sign_request(SENSOR_SECRET, body)})
    else:
        headers["X-Sensor-Token"] = SENSOR_SHARED_SECRET
    return body, headers


async def _emit_event(event: DeceptionEvent) -> None:
    sanitized = event.sanitized_copy()
    if registry.custom_emitter is not None:
        await registry.custom_emitter(sanitized)
        return
    body, headers = ingest_request(sanitized)
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(CONTROL_PLANE_INGEST_URL, headers=headers, content=body)
    except Exception:
        # Isolated runtime must never crash or block synthetic responses on telemetry backpressure
        pass


def _match_agent_signatures(request: Request, raw_body: bytes, source_ip: str) -> list[SignatureHit]:
    """Match offensive-AI-agent fingerprints on the RAW request, before any redaction.

    Some fingerprints are the frameworks' own canary credentials or tokens, which redaction would erase.
    Only signature IDs leave the sensor — never the raw values.
    """
    try:
        query = request.url.query
        ctx = RequestContext(
            method=request.method.upper(),
            uri=request.url.path + (f"?{query}" if query else ""),
            headers=dict(request.headers),
            body=raw_body[:16_384].decode("utf-8", errors="replace"),
            source_ip=source_ip,
        )
        return default_catalog().match(ctx, max_hits=50)
    except Exception:
        # Detection must never break the decoy's synthetic response.
        return []


# Severity a route's declared event raises (custom templates declare one per route).
DECLARED_SEVERITY = {
    "reconnaissance": Severity.LOW, "discovery": Severity.MEDIUM, "api_enumeration": Severity.MEDIUM,
    "credential_access": Severity.HIGH, "exploit_attempt": Severity.HIGH, "honeytoken_trigger": Severity.CRITICAL,
}
_SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _classify_interaction(subpath: str, method: str, route_spec: dict | None = None) -> tuple[EventCategory, Severity]:
    category, severity = _classify_by_path(subpath, method)
    declared = (route_spec or {}).get("event")
    if declared in DECLARED_SEVERITY and _SEVERITY_ORDER.index(DECLARED_SEVERITY[declared]) >= _SEVERITY_ORDER.index(severity):
        return EventCategory(declared), DECLARED_SEVERITY[declared]
    return category, severity


def _classify_by_path(subpath: str, method: str) -> tuple[EventCategory, Severity]:
    if "/latest/meta-data" in subpath or "/.env" in subpath:
        return EventCategory.HONEYTOKEN_TRIGGER, Severity.CRITICAL
    if method == "POST" and "login" in subpath:
        return EventCategory.CREDENTIAL_ACCESS, Severity.HIGH
    if subpath in {"/openapi.json", "/tools", "/v1/ledger/export"}:
        return EventCategory.API_ENUMERATION, Severity.MEDIUM
    return EventCategory.RECONNAISSANCE, Severity.LOW


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def serve_synthetic_decoy(full_path: str, request: Request):
    session_id = request.headers.get("x-decoy-session") or f"sess-{request.client.host if request.client else 'unknown'}"
    matched, subpath = registry.match("/" + full_path)
    diversion = registry.diversions.get(session_id)
    if matched is None and diversion is not None:
        # Held in the honeypot: paths outside every lure are served by the lure that caught this session.
        matched = registry.by_asset(diversion["asset_id"])
        subpath = "/" + full_path.strip("/")
    if matched is None:
        return JSONResponse(status_code=404, content={"error": "resource_not_found"})

    RUNTIME_HITS.labels(template_id=matched.template_id).inc()
    # Diverted by the edge Worker: trust the client address it reports only when the request is signed and fresh.
    client_ip = request.client.host if request.client else "0.0.0.0"
    raw_path = (request.scope.get("raw_path") or request.url.path.encode()).decode("latin-1")
    edge_ip = verify_edge(matched.edge_key, request.headers.get(EDGE_HEADER), session_id, request.method,
                          raw_path + (f"?{request.url.query}" if request.url.query else "")) if matched.edge_key else None
    if edge_ip:
        client_ip = edge_ip
    method = request.method.upper()
    raw_body_bytes = await request.body()
    query_raw = request.url.query
    body_text = raw_body_bytes.decode("utf-8", errors="replace")[:1024]

    # Never store passwords/secrets submitted to synthetic forms
    submitted_cred_fields = [
        marker for marker in ("password", "passwd", "secret", "token", "api_key") if marker in body_text.lower()
    ]
    headers_redacted = redact_mapping(dict(request.headers))
    category, severity = _classify_interaction(subpath, method, matched.routes.get(subpath))
    raw_hits = _match_agent_signatures(request, raw_body_bytes, client_ip)
    signature_hits = [h.signature_id for h in raw_hits]
    best_tier = None
    if signature_hits:
        verdict = attribute(default_catalog().hits_for_ids(signature_hits))
        best_tier = verdict.best_tier
        if verdict.best_tier == "T1":
            severity = Severity.CRITICAL
        elif verdict.best_tier == "T2" and severity in {Severity.LOW, Severity.MEDIUM}:
            severity = Severity.HIGH

    # Canaries coming back in: matched on the raw request (they would be redacted otherwise).
    canary_hits = find_canaries(
        "/" + full_path + ("?" + query_raw if query_raw else ""),
        " ".join(f"{k}:{v}" for k, v in request.headers.items()),
        raw_body_bytes[:16_384].decode("utf-8", errors="replace"),
    )
    if canary_hits:
        severity = Severity.CRITICAL
        category = EventCategory.HONEYTOKEN_TRIGGER
    # Typed honeytokens: only SHA-256 fingerprints of credential-like values leave the sensor.
    cred_fps = credential_fingerprints(
        "/" + full_path + ("?" + query_raw if query_raw else ""),
        dict(request.headers),
        raw_body_bytes[:16_384].decode("utf-8", errors="replace"),
    )

    # Counter-agent engagement decision (per asset policy, per session memory).
    policy = CounterAgentPolicy.from_config(matched.counter_agent)
    state = registry.sessions.touch(f"{matched.asset_id}:{session_id}")
    observe_pacing(state, time.monotonic(), {k.lower() for k in request.headers.keys()})
    engagement = Engagement(engaged=should_engage(policy, best_tier, state["engaged"], state)
                            or (diversion is not None and policy.mode == "engage"))
    if engagement.engaged:
        state["engaged"] = True
    raw_text = unquote_plus("/" + full_path + ("?" + query_raw if query_raw else "")) + "\n" + \
        unquote_plus(raw_body_bytes[:16_384].decode("utf-8", errors="replace"))
    worker_choice = None
    if engagement.engaged and policy.workers:
        catalog = default_catalog()
        sigs = [catalog.by_id[h.signature_id] for h in raw_hits if h.signature_id in catalog.by_id]
        worker_choice = choose_worker(sigs, {h.signature_id: h.evidence for h in raw_hits}, raw_text)
    if worker_choice is not None:
        engagement.worker, engagement.worker_source = worker_choice.worker, worker_choice.source
        category = EventCategory.EXPLOIT_ATTEMPT
        if severity in {Severity.LOW, Severity.MEDIUM}:
            severity = Severity.HIGH
    # Divert a recognised agent: T1 attribution, or a T1/T2 fingerprint that a worker is already answering.
    if (diversion is None and engagement.engaged and policy.divert
            and (best_tier == "T1" or (worker_choice is not None and best_tier in {"T1", "T2"}))):
        framework = worker_choice.framework if worker_choice else None
        reason = f"{best_tier} fingerprint" + (f", {worker_choice.worker} probe" if worker_choice else "")
        diversion = registry.diversions.divert(session_id, matched.asset_id, policy.divert_ttl_minutes, reason, framework)
        ENGAGEMENTS.labels(tactic="divert").inc()
    if diversion is not None:
        diversion["requests"] += 1
        engagement.diverted = True
    # Did the client go where a previous synthetic response told it to? (Strong sign of an adaptive agent.)
    request_path = "/" + full_path.strip("/")
    engagement.followed_link = request_path in state["links"] or request_path.split("?")[0] in state["links"]

    event = DeceptionEvent(
        tenant_id=matched.tenant_id,
        sensor_id=SENSOR_ID,
        asset_id=matched.asset_id,
        campaign_id=matched.campaign_id,
        session_id=session_id,
        source_metadata={
            "source_ip": client_ip,
            "via_edge": bool(edge_ip),
            "user_agent": request.headers.get("user-agent", "unknown"),
            "headers": headers_redacted,
        },
        event_category=category,
        event_action=f"http_{method.lower()}_{subpath}",
        severity=severity,
        detection_confidence=0.85 if severity in {Severity.HIGH, Severity.CRITICAL} else 0.65,
        redacted_payload={
            "method": method,
            "path": subpath,
            "query": redact_mapping(dict(request.query_params)),
            "submitted_credential_fields": submitted_cred_fields,
            "body_length": len(raw_body_bytes),
            "counter_agent": None,  # filled in below once the response is decided
        },
        signature_hits=signature_hits,
        canary_hits=canary_hits,
        credential_fingerprints=cred_fps,
        idempotency_key=f"{SENSOR_ID}-{uuid4()}",
    )
    # AI lures (LLM API, MCP) answer dynamically; everything else uses the template's static routes.
    ids = (matched.tenant_id, matched.asset_id, session_id)
    ai_ctx = AiContext(
        endpoint_prefix=matched.endpoint_path, engaged=engagement.engaged,
        issue_canary=(lambda slot: canary_for(CANARY_SECRET, *ids, slot)) if engagement.engaged and policy.canaries else (lambda slot: None),
    )
    dynamic = ai_respond(matched.template_id, method, subpath, raw_body_bytes[:65_536].decode("utf-8", errors="replace"), ai_ctx)
    if dynamic is not None:
        engagement.worker = engagement.worker_source = None  # AI lures answer prompts and tool calls themselves
        status_code, body, capture = dynamic
        event.redacted_payload.update(capture)
        mcp = capture.get("mcp") or {}
        if mcp.get("method") == "tools/call":
            event.severity = Severity.CRITICAL if mcp.get("sensitive") else Severity.HIGH
        elif capture.get("llm", {}).get("api") not in (None, "models") and event.severity in {Severity.LOW, Severity.MEDIUM}:
            event.severity = Severity.HIGH
        if engagement.engaged:
            engagement.canaries_issued += ai_ctx.issued
            if ai_ctx.issued:
                engagement.tactics.append("canary")
            if ai_ctx.steered:
                engagement.tactics.append("steer")
            if len(state["links"]) < 400:
                state["links"].add(matched.endpoint_path.rstrip("/") + "/internal/v2/export")
            seed = hashlib.sha256(f"{session_id}:{state['requests']}".encode()).digest()
            engagement.delay_ms = tarpit_delay_ms(policy, state["requests"], seed)
            if engagement.delay_ms:
                engagement.tactics.append("tarpit")
            for t in engagement.tactics:
                ENGAGEMENTS.labels(tactic=t).inc()
        event.redacted_payload["counter_agent"] = engagement.summary() if engagement.engaged else None
        await _emit_event(event)
        if engagement.delay_ms and TARPIT_SLEEP_SCALE > 0:
            await asyncio.sleep(engagement.delay_ms / 1000 * TARPIT_SLEEP_SCALE)
        if status_code == 202 and body == "":
            return Response(status_code=202)
        return JSONResponse(status_code=status_code, content=body)

    if worker_choice is not None:
        ids = (matched.tenant_id, matched.asset_id, session_id)
        wr = worker_respond(worker_choice, WorkerContext(CANARY_SECRET, *ids, matched.endpoint_path, raw_text,
                                                         worker_choice.marker, policy.canaries))
        WORKER_HITS.labels(worker=worker_choice.worker).inc()
        engagement.tactics.append("worker")
        engagement.canaries_issued += wr.canaries
        if wr.canaries:
            engagement.tactics.append("canary")
        seed = hashlib.sha256(f"{session_id}:{state['requests']}".encode()).digest()
        engagement.delay_ms = tarpit_delay_ms(policy, state["requests"], seed) + wr.delay_ms
        if engagement.delay_ms:
            engagement.tactics.append("tarpit")
        for t in engagement.tactics:
            ENGAGEMENTS.labels(tactic=t).inc()
        event.redacted_payload["counter_agent"] = engagement.summary()
        await _emit_event(event)
        if engagement.delay_ms and TARPIT_SLEEP_SCALE > 0:
            await asyncio.sleep(engagement.delay_ms / 1000 * TARPIT_SLEEP_SCALE)
        if wr.content_type == "application/json":
            return JSONResponse(status_code=wr.status, content=wr.body, headers=wr.headers)
        return Response(status_code=wr.status, content=str(wr.body), media_type=wr.content_type, headers=wr.headers)

    route_spec = matched.routes.get(subpath) or matched.routes.get("/") or {
        "status": 404,
        "content_type": "application/json",
        "body": {"error": "synthetic_endpoint_not_found"},
    }
    status_code = int(route_spec.get("status", 200))
    content_type = str(route_spec.get("content_type", "application/json"))
    body = route_spec.get("body", "")

    if engagement.engaged:
        ids = (matched.tenant_id, matched.asset_id, session_id)
        if policy.maze and subpath not in matched.routes:
            body, issued = maze_page(CANARY_SECRET, *ids, matched.endpoint_path, subpath, with_canary=policy.canaries)
            status_code, content_type = 200, "application/json"
            served = [link["href"] for link in body.get("_links", [])] + [body.get("pagination", {}).get("next", "")]
            if len(state["links"]) < 400:
                state["links"].update(h for h in served if h)
            engagement.maze_page = True
            engagement.tactics.append("maze")
            engagement.canaries_issued += issued
        elif policy.canaries and content_type == "application/json":
            body, issued = plant_canary(body, CANARY_SECRET, *ids)
            engagement.canaries_issued += issued
        if engagement.canaries_issued:
            engagement.tactics.append("canary")
        seed = hashlib.sha256(f"{session_id}:{state['requests']}".encode()).digest()
        engagement.delay_ms = tarpit_delay_ms(policy, state["requests"], seed)
        if engagement.delay_ms:
            engagement.tactics.append("tarpit")
        for t in engagement.tactics:
            ENGAGEMENTS.labels(tactic=t).inc()

    event.redacted_payload["counter_agent"] = engagement.summary() if engagement.engaged else None
    if not engagement.engaged and engagement.followed_link:
        event.redacted_payload["counter_agent"] = {"engaged": False, "followed_link": True}
    await _emit_event(event)
    if engagement.delay_ms and TARPIT_SLEEP_SCALE > 0:
        await asyncio.sleep(engagement.delay_ms / 1000 * TARPIT_SLEEP_SCALE)

    if content_type == "application/json":
        return JSONResponse(status_code=status_code, content=body)
    return Response(status_code=status_code, content=str(body), media_type=content_type)

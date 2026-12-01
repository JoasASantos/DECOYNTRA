"""Isolated DECOYNTRA Deception Data Plane Runtime.

Zero database/Redis credentials. Zero Docker socket access.
Captures interactions against synthetic services, redacts secrets before leaving the sensor,
and emits validated DeceptionEvent payloads to the Control Plane ingestion endpoint.
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import uuid4

import httpx
from agent_signatures import RequestContext, attribute, default_catalog
from deception_sdk import BUILTIN_TEMPLATES
from event_schema import DeceptionEvent, EventCategory, Severity, redact_mapping
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from pydantic import BaseModel

SENSOR_ID = os.getenv("SENSOR_ID", "runtime-edge-01")
CONTROL_PLANE_INGEST_URL = os.getenv("CONTROL_PLANE_INGEST_URL", "http://localhost:8000/api/v1/ingest/events")
SENSOR_SHARED_SECRET = os.getenv("SENSOR_SHARED_SECRET", "dev-sensor-shared-secret-change-me")
CONTROLLER_TOKEN = os.getenv("CONTROLLER_TOKEN", "dev-controller-token-change-me")

RUNTIME_HITS = Counter("decoyntra_runtime_hits_total", "Total synthetic decoy interactions", ["template_id"])


class DeployedAssetRoute(BaseModel):
    asset_id: str
    tenant_id: str
    template_id: str
    endpoint_path: str
    campaign_id: str | None = None
    config_version: int = 1
    routes: dict[str, dict[str, Any]] = {}


class RuntimeRegistry:
    def __init__(self) -> None:
        self.assets_by_prefix: dict[str, DeployedAssetRoute] = {}
        self.custom_emitter: Callable[[DeceptionEvent], Awaitable[None]] | None = None

    def register(self, route: DeployedAssetRoute) -> None:
        prefix = "/" + route.endpoint_path.strip("/")
        if not route.routes and route.template_id in BUILTIN_TEMPLATES:
            route.routes = BUILTIN_TEMPLATES[route.template_id].routes
        self.assets_by_prefix[prefix] = route

    def retire(self, asset_id: str) -> None:
        to_remove = [k for k, v in self.assets_by_prefix.items() if v.asset_id == asset_id]
        for key in to_remove:
            del self.assets_by_prefix[key]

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


@app.delete("/_internal/routes/{asset_id}")
def retire_route(asset_id: str, x_controller_token: str | None = Header(default=None)):
    _verify_controller(x_controller_token)
    registry.retire(asset_id)
    return {"retired": True, "asset_id": asset_id}


async def _emit_event(event: DeceptionEvent) -> None:
    sanitized = event.sanitized_copy()
    if registry.custom_emitter is not None:
        await registry.custom_emitter(sanitized)
        return
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(
                CONTROL_PLANE_INGEST_URL,
                headers={"X-Sensor-Token": SENSOR_SHARED_SECRET},
                json=sanitized.model_dump(mode="json"),
            )
    except Exception:
        # Isolated runtime must never crash or block synthetic responses on telemetry backpressure
        pass


def _match_agent_signatures(request: Request, raw_body: bytes) -> list[str]:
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
            source_ip=request.client.host if request.client else "",
        )
        return [hit.signature_id for hit in default_catalog().match(ctx, max_hits=50)]
    except Exception:
        # Detection must never break the decoy's synthetic response.
        return []


def _classify_interaction(subpath: str, method: str) -> tuple[EventCategory, Severity]:
    if "/latest/meta-data" in subpath or "/.env" in subpath:
        return EventCategory.HONEYTOKEN_TRIGGER, Severity.CRITICAL
    if method == "POST" and "login" in subpath:
        return EventCategory.CREDENTIAL_ACCESS, Severity.HIGH
    if subpath in {"/openapi.json", "/tools", "/v1/ledger/export"}:
        return EventCategory.API_ENUMERATION, Severity.MEDIUM
    return EventCategory.RECONNAISSANCE, Severity.LOW


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def serve_synthetic_decoy(full_path: str, request: Request):
    matched, subpath = registry.match("/" + full_path)
    if matched is None:
        return JSONResponse(status_code=404, content={"error": "resource_not_found"})

    RUNTIME_HITS.labels(template_id=matched.template_id).inc()
    method = request.method.upper()
    raw_body_bytes = await request.body()
    body_text = raw_body_bytes.decode("utf-8", errors="replace")[:1024]

    # Never store passwords/secrets submitted to synthetic forms
    submitted_cred_fields = [
        marker for marker in ("password", "passwd", "secret", "token", "api_key") if marker in body_text.lower()
    ]
    headers_redacted = redact_mapping(dict(request.headers))
    session_id = request.headers.get("x-decoy-session") or f"sess-{request.client.host if request.client else 'unknown'}"
    category, severity = _classify_interaction(subpath, method)
    signature_hits = _match_agent_signatures(request, raw_body_bytes)
    if signature_hits:
        verdict = attribute(default_catalog().hits_for_ids(signature_hits))
        if verdict.best_tier == "T1":
            severity = Severity.CRITICAL
        elif verdict.best_tier == "T2" and severity in {Severity.LOW, Severity.MEDIUM}:
            severity = Severity.HIGH

    event = DeceptionEvent(
        tenant_id=matched.tenant_id,
        sensor_id=SENSOR_ID,
        asset_id=matched.asset_id,
        campaign_id=matched.campaign_id,
        session_id=session_id,
        source_metadata={
            "source_ip": request.client.host if request.client else "0.0.0.0",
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
        },
        signature_hits=signature_hits,
        idempotency_key=f"{SENSOR_ID}-{uuid4()}",
    )
    await _emit_event(event)

    route_spec = matched.routes.get(subpath) or matched.routes.get("/") or {
        "status": 404,
        "content_type": "application/json",
        "body": {"error": "synthetic_endpoint_not_found"},
    }
    status_code = int(route_spec.get("status", 200))
    content_type = str(route_spec.get("content_type", "application/json"))
    body = route_spec.get("body", "")

    if content_type == "application/json":
        return JSONResponse(status_code=status_code, content=body)
    return Response(status_code=status_code, content=str(body), media_type=content_type)

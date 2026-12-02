"""DECOYNTRA Control Plane FastAPI entrypoint."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.core.config import settings
from app.core.observability import configure_observability
from app.core.security import decode_access_token, rate_limiter
from app.db.session import engine, init_db
from app.services.connector_dispatch import run_outbox_poller
from app.services.runtime_sync import run_reconciler
from app.services.report_schedules import run_poller as run_report_poller
from app.services.aws_honeytokens import run_poller as run_aws_poller
from app.routers import (
    adaptations,
    approvals,
    audit,
    auth,
    autopilot,
    benchmarks,
    campaigns,
    change_requests,
    code_deception,
    connectors,
    edge,
    cortex,
    ingest,
    integrations,
    honeytokens,
    intel,
    learning,
    reports,
    sensors,
    inventory,
    metrics,
    mirage,
    sentinel,
    taxii,
    templates,
    tenants,
)
from app.routers.phase2 import atlas_router, hunt_router, morph_router, proof_router, research_router, twin_router, zero_router
from app.ws.manager import ws_manager


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_observability()
    init_db()
    if engine.dialect.name == "sqlite" and settings.decoyntra_env != "test":  # PostgreSQL: migration 0015
        from sqlalchemy.orm import Session as _Session

        from app.services.event_derive import backfill

        try:
            with _Session(bind=engine) as _db:
                backfill(_db)
                _db.commit()
        except Exception:  # noqa: BLE001 - a local convenience must never block startup
            logging.getLogger("decoyntra.db").exception("derived-column backfill failed; summaries may miss old events")
    tasks = []
    if settings.decoyntra_env != "test":
        if settings.connector_outbox_interval_seconds > 0:
            tasks.append(asyncio.create_task(run_outbox_poller(engine, settings.connector_outbox_interval_seconds)))
        if settings.runtime_reconcile_interval_seconds > 0:
            tasks.append(asyncio.create_task(run_reconciler(engine, settings.runtime_reconcile_interval_seconds)))
        if settings.report_schedule_poll_seconds > 0:
            tasks.append(asyncio.create_task(run_report_poller(engine, settings.report_schedule_poll_seconds)))
        if settings.aws_honeytoken_poll_seconds > 0:
            tasks.append(asyncio.create_task(run_aws_poller(engine, settings.aws_honeytoken_poll_seconds)))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


app = FastAPI(
    title="DECOYNTRA Adaptive Cyber Deception Platform",
    version="0.1.0",
    description="Control Plane API for DECOYNTRA — Make reality the attacker's hardest problem.",
    lifespan=lifespan,
)

origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.check(f"{client_ip}:{request.url.path}"):
        return JSONResponse(status_code=status.HTTP_429_TOO_MANY_REQUESTS, content={"detail": "Rate limit exceeded."})

    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.get("/healthz", tags=["System"])
def healthz():
    return {"status": "ok", "service": "decoyntra-control-plane", "env": settings.decoyntra_env}


@app.get("/metrics", tags=["System"])
def prometheus_metrics():
    return PlainTextResponse(generate_latest().decode("utf-8"), media_type=CONTENT_TYPE_LATEST)


WS_SUBPROTOCOL = "decoyntra.v1"


@app.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket, token: str | None = None):
    # Preferred: Sec-WebSocket-Protocol: decoyntra.v1, bearer.<jwt>  (keeps the token out of URLs and access logs).
    # The ?token= query parameter is still accepted for older clients; access logs mask it.
    offered = [p.strip() for p in websocket.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
    subprotocol = WS_SUBPROTOCOL if WS_SUBPROTOCOL in offered else None
    for proto in offered:
        if proto.startswith("bearer."):
            token = proto[len("bearer."):]
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()
    if not token:
        await websocket.close(code=1008)
        return

    try:
        payload = decode_access_token(token)
        tenant_id = str(payload["tenant_id"])
    except Exception:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(tenant_id, websocket, subprotocol=subprotocol)
    try:
        await websocket.send_json({"type": "connected", "tenant_id": tenant_id})
        while True:
            _ = await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(tenant_id, websocket)
    except Exception:
        await ws_manager.disconnect(tenant_id, websocket)


for router in (
    auth.router,
    tenants.router,
    mirage.router,
    ingest.router,
    sentinel.router,
    cortex.router,
    approvals.router,
    audit.router,
    metrics.router,
    integrations.router,
    intel.router,
    connectors.router,
    code_deception.router,
    adaptations.router,
    autopilot.router,
    inventory.router,
    honeytokens.router,
    learning.router,
    reports.router,
    sensors.router,
    benchmarks.router,
    change_requests.router,
    campaigns.router,
    templates.router,
    edge.router,
    morph_router,
    twin_router,
    atlas_router,
    zero_router,
    hunt_router,
    proof_router,
    research_router,
):
    app.include_router(router, prefix=settings.api_prefix)

# TAXII 2.1 lives at the conventional root path (/taxii2/), outside the versioned API prefix.
app.include_router(taxii.router)

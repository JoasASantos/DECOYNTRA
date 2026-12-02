"""Edge diversion API: Cloudflare Workers that send recognised offensive agents into a lure (the rabbit hole)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal

from agent_workers import tool_coverage
from agent_signatures import default_catalog
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.secret_box import seal
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionAsset, EdgeWorker, IntegrationConnector
from app.db.session import get_db, set_tenant_rls_context
from app.services import edge
from app.services.audit import record_audit_event
from app.services.connector_dispatch import instantiate, run_safely

router = APIRouter(prefix="/mirage/edge", tags=["edge"])


class EdgeOptions(BaseModel):
    divert_tiers: list[Literal["T1", "T2"]] = ["T1"]
    ttl_minutes: int = Field(default=360, ge=5, le=1440)
    inspect_body: bool = True
    exclude_paths: list[str] = Field(default_factory=list, max_length=50)
    allowlist: list[str] = Field(default_factory=list, max_length=200)
    route: str = Field(default="", max_length=255)
    zone_name: str = Field(default="", max_length=255)


class CreateEdgeWorker(BaseModel):
    asset_id: str
    name: str = Field(min_length=1, max_length=63)
    protected_site: str = Field(default="", max_length=255)
    honeypot_origin: str = Field(min_length=1, max_length=255)
    mode: Literal["divert", "observe"] = "divert"
    options: EdgeOptions = Field(default_factory=EdgeOptions)
    connector_id: str | None = None


class UpdateEdgeWorker(BaseModel):
    protected_site: str | None = Field(default=None, max_length=255)
    honeypot_origin: str | None = Field(default=None, max_length=255)
    mode: Literal["divert", "observe"] | None = None
    options: EdgeOptions | None = None
    connector_id: str | None = None


class SimulateRequest(BaseModel):
    method: str = Field(default="GET", max_length=10)
    path: str = Field(default="/", max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", max_length=16_384)
    source_ip: str = Field(default="", max_length=45)
    divert_tiers: list[Literal["T1", "T2"]] = ["T1"]


def _audit(db: Session, p: Principal, action: str, worker: EdgeWorker, **details) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=f"mirage.edge.{action}",
                       resource_type="edge_worker", resource_id=worker.id, details={"name": worker.name, **details})


def _get(db: Session, p: Principal, worker_id: str) -> tuple[EdgeWorker, DeceptionAsset | None]:
    set_tenant_rls_context(db, p.tenant_id)
    w = db.scalars(select(EdgeWorker).where(EdgeWorker.id == worker_id, EdgeWorker.tenant_id == p.tenant_id)).first()
    if w is None:
        raise HTTPException(status_code=404, detail="Edge worker not found.")
    return w, db.get(DeceptionAsset, w.asset_id)


def _connector(db: Session, p: Principal, connector_id: str | None) -> IntegrationConnector | None:
    if not connector_id:
        return None
    c = db.scalars(select(IntegrationConnector).where(IntegrationConnector.id == connector_id,
                                                      IntegrationConnector.tenant_id == p.tenant_id)).first()
    if c is None or c.connector_type != "cloudflare":
        raise HTTPException(status_code=422, detail="Choose a Cloudflare connector.")
    return c


async def _push_lure(db: Session, asset: DeceptionAsset | None) -> None:
    """Re-send the lure to the sensor so it holds the current edge key (or none)."""
    if asset is not None and asset.lifecycle_status == "deployed":
        from app.routers.mirage import _notify_deployment_controller

        await _notify_deployment_controller("deploy", asset)


def _view(db: Session, w: EdgeWorker, asset: DeceptionAsset | None) -> dict:
    conn = db.get(IntegrationConnector, w.connector_id) if w.connector_id else None
    return edge.serialize(w, asset, conn)


@router.get("")
def list_edge_workers(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(EdgeWorker).where(EdgeWorker.tenant_id == principal.tenant_id).order_by(EdgeWorker.created_at)).all()
    return [_view(db, w, db.get(DeceptionAsset, w.asset_id)) for w in rows]


@router.get("/options")
def edge_options(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    taken = set(db.scalars(select(EdgeWorker.asset_id).where(EdgeWorker.tenant_id == principal.tenant_id)))
    lures = db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == principal.tenant_id,
                                                    DeceptionAsset.lifecycle_status != "retired").order_by(DeceptionAsset.name)).all()
    conns = db.scalars(select(IntegrationConnector).where(IntegrationConnector.tenant_id == principal.tenant_id,
                                                          IntegrationConnector.connector_type == "cloudflare")).all()
    catalog = default_catalog()
    return {
        "lures": [{"id": a.id, "name": a.name, "endpoint_path": a.endpoint_path, "live": a.lifecycle_status == "deployed",
                   "has_worker": a.id in taken} for a in lures],
        "connectors": [{"id": c.id, "name": c.name, "enabled": c.enabled} for c in conns],
        "rules": {t: len([s for s in catalog.signatures if s.tier == t]) for t in ("T1", "T2")},
        "defaults": edge.DEFAULT_OPTIONS,
    }


@router.get("/payload-workers")
def payload_workers(principal: Principal = Depends(get_current_principal)):
    """Which exploit probes the sensor answers like a vulnerable system, and which tools they cover."""
    return tool_coverage(default_catalog())


@router.post("/simulate")
def simulate(payload: SimulateRequest, principal: Principal = Depends(get_current_principal)):
    return edge.simulate(payload.method, payload.path, payload.headers, payload.body, payload.source_ip, payload.divert_tiers)


@router.post("", status_code=201)
async def create_edge_worker(payload: CreateEdgeWorker,
                             principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
                             db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == payload.asset_id,
                                                    DeceptionAsset.tenant_id == principal.tenant_id)).first()
    if asset is None or asset.lifecycle_status == "retired":
        raise HTTPException(status_code=422, detail="Choose a lure that is not retired.")
    if not edge.NAME_RE.fullmatch(payload.name):
        raise HTTPException(status_code=422, detail="Worker name: lowercase letters, digits and dashes.")
    for clash, msg in ((EdgeWorker.asset_id == asset.id, "This lure already has an edge worker."),
                       (EdgeWorker.name == payload.name, "An edge worker with this name already exists.")):
        if db.scalars(select(EdgeWorker.id).where(EdgeWorker.tenant_id == principal.tenant_id, clash)).first():
            raise HTTPException(status_code=409, detail=msg)
    try:
        origin = edge.validate_origin(payload.honeypot_origin)
        options = edge.clean_options(payload.options.model_dump())
    except edge.EdgeError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    conn = _connector(db, principal, payload.connector_id)
    key = edge.new_key()
    w = EdgeWorker(tenant_id=principal.tenant_id, asset_id=asset.id, name=payload.name, protected_site=payload.protected_site.strip(),
                   honeypot_origin=origin, mode=payload.mode, options_json=json.dumps(options), key_ciphertext=seal({"key": key}),
                   connector_id=conn.id if conn else None, created_by=principal.user_id)
    db.add(w)
    db.flush()
    _audit(db, principal, "created", w, asset_id=asset.id, mode=w.mode, divert_tiers=options["divert_tiers"])
    await _push_lure(db, asset)
    db.commit()
    # The key is returned once, for `wrangler secret put EDGE_SECRET` when the Worker is deployed by hand.
    return {**_view(db, w, asset), "edge_key": key}


@router.patch("/{worker_id}")
async def update_edge_worker(worker_id: str, payload: UpdateEdgeWorker,
                             principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
                             db: Session = Depends(get_db)):
    w, asset = _get(db, principal, worker_id)
    try:
        if payload.honeypot_origin is not None:
            w.honeypot_origin = edge.validate_origin(payload.honeypot_origin)
        if payload.options is not None:
            w.options_json = json.dumps(edge.clean_options(payload.options.model_dump()))
    except edge.EdgeError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    if payload.protected_site is not None:
        w.protected_site = payload.protected_site.strip()
    if payload.mode is not None:
        w.mode = payload.mode
    if "connector_id" in payload.model_fields_set:
        conn = _connector(db, principal, payload.connector_id)
        w.connector_id = conn.id if conn else None
    if w.status == "deployed":
        w.status = "outdated"  # the deployed script no longer matches: redeploy
    _audit(db, principal, "updated", w, fields=sorted(payload.model_fields_set))
    db.commit()
    return _view(db, w, asset)


@router.post("/{worker_id}/rotate-key")
async def rotate_key(worker_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
                     db: Session = Depends(get_db)):
    w, asset = _get(db, principal, worker_id)
    key = edge.new_key()
    w.key_ciphertext = seal({"key": key})
    if w.status == "deployed":
        w.status = "outdated"
    _audit(db, principal, "key_rotated", w)
    await _push_lure(db, asset)
    db.commit()
    return {**_view(db, w, asset), "edge_key": key}


@router.get("/{worker_id}/files/{filename}")
def download(worker_id: str, filename: Literal["worker.js", "wrangler.toml"],
             principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    w, asset = _get(db, principal, worker_id)
    if asset is None:
        raise HTTPException(status_code=409, detail="The lure of this worker no longer exists.")
    body = edge.script_for(w, asset) if filename == "worker.js" else edge.wrangler_for(w)
    media = "application/javascript" if filename == "worker.js" else "text/plain"
    return PlainTextResponse(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.post("/{worker_id}/deploy")
async def deploy(worker_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
                 db: Session = Depends(get_db)):
    """Upload the Worker to Cloudflare through the chosen connector. Attaching it to a route stays in Cloudflare."""
    w, asset = _get(db, principal, worker_id)
    if asset is None:
        raise HTTPException(status_code=409, detail="The lure of this worker no longer exists.")
    conn = _connector(db, principal, w.connector_id)
    if conn is None:
        raise HTTPException(status_code=409, detail="Choose a Cloudflare connector first, or download the files and deploy with wrangler.")
    script = edge.script_for(w, asset)

    async def call():
        return await instantiate(conn).deploy_worker(w.name, script, edge.key_of(w), w.honeypot_origin, edge.COMPATIBILITY_DATE)

    result, error = await run_safely(call)
    ok = bool(result and result.ok)
    w.status, w.last_error = ("deployed", "") if ok else ("failed", (error or (result.detail if result else "")) or "")[:1000]
    if ok:
        w.deployed_at = datetime.now(timezone.utc)
    _audit(db, principal, "deployed", w, connector_id=conn.id, ok=ok)
    await _push_lure(db, asset)
    db.commit()
    return {**_view(db, w, asset), "result": result.detail if result else error}


@router.delete("/{worker_id}")
async def delete_edge_worker(worker_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
                             db: Session = Depends(get_db)):
    w, asset = _get(db, principal, worker_id)
    removed = None
    if w.status in ("deployed", "outdated") and w.connector_id:
        conn = _connector(db, principal, w.connector_id)

        async def call():
            return await instantiate(conn).delete_worker(w.name)

        result, error = await run_safely(call)
        removed = bool(result and result.ok)
    _audit(db, principal, "deleted", w, removed_from_cloudflare=removed)
    db.delete(w)
    db.flush()
    await _push_lure(db, asset)  # the sensor drops the key, so nothing signed with it is trusted any more
    db.commit()
    return {"deleted": True, "removed_from_cloudflare": removed}

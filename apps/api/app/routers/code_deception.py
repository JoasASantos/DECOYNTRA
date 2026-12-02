"""Deception-as-code: plant decoy files with canary credentials in source repositories via pull requests."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from integration_connectors import ConnectorError
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import CanaryToken, CodeDeceptionPlacement, DeceptionAsset, IntegrationConnector
from app.db.session import get_db, set_tenant_rls_context
from app.services.audit import record_audit_event
from app.services.canaries import new_token
from app.services.code_deception import DECOY_KINDS, build_decoy, pull_request_body
from app.services.connector_dispatch import instantiate, run_safely

router = APIRouter(prefix="/code-deception", tags=["Deception-as-code"])


class PlantRequest(BaseModel):
    connector_id: str
    repository: str = Field(min_length=3, max_length=200)
    kind: Literal["env_file", "service_config", "runbook"] = "env_file"
    path: str | None = Field(default=None, max_length=300)
    base_branch: str | None = Field(default=None, max_length=200)
    lure_asset_id: str


def _github(db: Session, principal: Principal, connector_id: str) -> IntegrationConnector:
    row = db.scalars(select(IntegrationConnector).where(
        IntegrationConnector.id == connector_id, IntegrationConnector.tenant_id == principal.tenant_id,
        IntegrationConnector.connector_type == "github")).first()
    if row is None:
        raise HTTPException(status_code=404, detail="GitHub connector not found.")
    if not row.enabled:
        raise HTTPException(status_code=409, detail="This GitHub connector is paused.")
    return row


def _lure(db: Session, principal: Principal, asset_id: str) -> DeceptionAsset:
    asset = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Lure not found.")
    if asset.lifecycle_status != "deployed":
        raise HTTPException(status_code=409, detail="Deploy the lure first: the decoy must point at something that answers.")
    return asset


def _lure_url(asset: DeceptionAsset) -> str:
    return settings.decoy_public_base_url.rstrip("/") + asset.endpoint_path


def _serialize(p: CodeDeceptionPlacement, reuse: dict[str, int] | None = None) -> dict[str, Any]:
    return {
        "id": p.id, "connector_id": p.connector_id, "repository": p.repository, "kind": p.kind,
        "kind_label": DECOY_KINDS.get(p.kind, {}).get("label", p.kind), "path": p.path, "base_branch": p.base_branch,
        "branch": p.branch, "lure_asset_id": p.lure_asset_id, "pr_number": p.pr_number, "pr_url": p.pr_url,
        "status": p.status, "last_error": p.last_error, "created_at": p.created_at.isoformat(),
        "updated_at": p.updated_at.isoformat(), "canary_uses": (reuse or {}).get(p.id, 0),
    }


@router.get("/kinds")
def list_kinds(principal: Principal = Depends(get_current_principal)):
    return [{"kind": k, **v} for k, v in DECOY_KINDS.items()]


@router.get("/placements")
def list_placements(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(CodeDeceptionPlacement).where(CodeDeceptionPlacement.tenant_id == principal.tenant_id)
                      .order_by(desc(CodeDeceptionPlacement.created_at))).all()
    reuse = dict(db.execute(
        select(CanaryToken.placement_id, func.sum(CanaryToken.reuse_count))
        .where(CanaryToken.tenant_id == principal.tenant_id, CanaryToken.placement_id.is_not(None))
        .group_by(CanaryToken.placement_id)).all())
    return [_serialize(r, {k: int(v or 0) for k, v in reuse.items()}) for r in rows]


@router.get("/connectors/{connector_id}/repositories")
async def list_repositories(connector_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    row = _github(db, principal, connector_id)
    try:
        return await instantiate(row).list_repositories()  # type: ignore[attr-defined]
    except ConnectorError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/preview")
def preview(payload: PlantRequest, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Exactly what the pull request would add, with placeholder canaries (real ones are minted on plant)."""
    set_tenant_rls_context(db, principal.tenant_id)
    asset = _lure(db, principal, payload.lure_asset_id)
    decoy = build_decoy(payload.kind, payload.path, _lure_url(asset), ["dctk_" + "x" * 24, "dctk_" + "y" * 24])
    return {"path": decoy.path, "content": decoy.content, "title": decoy.title, "lure_url": _lure_url(asset)}


@router.post("/placements", status_code=status.HTTP_201_CREATED)
async def plant(
    payload: PlantRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    connector = _github(db, principal, payload.connector_id)
    asset = _lure(db, principal, payload.lure_asset_id)
    canaries = [new_token(), new_token()]
    decoy = build_decoy(payload.kind, payload.path, _lure_url(asset), canaries)

    placement = CodeDeceptionPlacement(
        tenant_id=principal.tenant_id, connector_id=connector.id, repository=payload.repository, kind=payload.kind,
        path=decoy.path, base_branch=payload.base_branch or "", branch="", lure_asset_id=asset.id, created_by=principal.user_id,
    )
    db.add(placement)
    db.flush()
    placement.branch = f"decoyntra/decoy-{placement.id[:8]}"
    label = f"github:{payload.repository}:{decoy.path}"
    for tok in canaries:
        db.add(CanaryToken(tenant_id=principal.tenant_id, token=tok, origin_kind="repository", label=label,
                           asset_id=asset.id, placement_id=placement.id))

    async def propose():
        return await instantiate(connector).propose_file(  # type: ignore[attr-defined]
            payload.repository, payload.base_branch, placement.branch, decoy.path, decoy.content,
            decoy.title, pull_request_body(payload.kind, decoy.path, placement.id), decoy.commit_message,
        )

    result, error = await run_safely(propose)
    if error or not isinstance(result, dict):
        placement.status, placement.last_error = "failed", (error or "unexpected response")[:1000]
    else:
        placement.status, placement.base_branch = "pr_open", result["base_branch"]
        placement.pr_number, placement.pr_url = result["number"], result["url"]
    record_audit_event(
        db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
        action="code_deception.planted" if placement.status == "pr_open" else "code_deception.failed",
        resource_type="code_deception_placement", resource_id=placement.id,
        details={"repository": payload.repository, "path": decoy.path, "kind": payload.kind, "pr_url": placement.pr_url,
                 "error": placement.last_error or None},
    )
    db.commit()
    if placement.status == "failed":
        raise HTTPException(status_code=502, detail=f"GitHub refused the pull request: {placement.last_error}")
    return _serialize(placement)


@router.post("/placements/{placement_id}/sync")
async def sync_placement(placement_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    p = db.scalars(select(CodeDeceptionPlacement).where(CodeDeceptionPlacement.id == placement_id,
                                                       CodeDeceptionPlacement.tenant_id == principal.tenant_id)).first()
    if p is None:
        raise HTTPException(status_code=404, detail="Placement not found.")
    if not p.pr_number:
        return _serialize(p)
    connector = _github(db, principal, p.connector_id)

    async def state():
        return await instantiate(connector).pull_request_state(p.repository, p.pr_number)  # type: ignore[attr-defined]

    result, error = await run_safely(state)
    if error:
        p.last_error = error[:1000]
    elif isinstance(result, str):
        p.status, p.last_error = result, ""
    db.commit()
    return _serialize(p)

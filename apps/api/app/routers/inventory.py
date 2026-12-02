"""Asset inventory and intelligent deception placement."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from placement import KINDS, LURE_FOR_KIND
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import InventoryAsset
from app.db.session import get_db, set_tenant_rls_context
from app.services import inventory as inv
from app.services.audit import record_audit_event
from mirage import MirageService

router = APIRouter(tags=["Inventory & placement"])
_templates = {t["template_id"]: t["name"] for t in MirageService().list_templates()}
WRITE = (Role.ADMINISTRATOR, Role.OPERATOR)


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str = "web_app"
    environment: str = "production"
    zone: str = Field(default="default", max_length=64)
    criticality: str = "medium"
    internet_facing: bool = False
    owner: str = Field(default="", max_length=120)
    links: list[str] = Field(default_factory=list, max_length=50)
    tags: list[str] = Field(default_factory=list, max_length=20)


class ImportIn(BaseModel):
    format: Literal["csv", "json"]
    content: str = Field(min_length=1, max_length=512_000)


def _audit(db: Session, p: Principal, action: str, rid: str, details: dict) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=action,
                       resource_type="inventory_asset", resource_id=rid, details=details)


@router.get("/inventory")
def list_inventory(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(InventoryAsset).where(InventoryAsset.tenant_id == principal.tenant_id)
                      .order_by(InventoryAsset.name)).all()
    return {"items": [inv.serialize(a) for a in rows],
            "kinds": [{"id": k, "lure": LURE_FOR_KIND[k]} for k in KINDS]}


@router.post("/inventory", status_code=status.HTTP_201_CREATED)
def add_asset(payload: AssetIn, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rec, err = inv.validate(payload.model_dump())
    if err:
        raise HTTPException(status_code=422, detail=err)
    row, created = inv.upsert(db, principal.tenant_id, rec, "manual", principal.user_id)
    _audit(db, principal, "inventory.asset.saved", row.id, {"key": row.key, "created": created})
    db.commit()
    return inv.serialize(row)


@router.put("/inventory/{asset_id}")
def update_asset(asset_id: str, payload: AssetIn, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(InventoryAsset).where(InventoryAsset.id == asset_id, InventoryAsset.tenant_id == principal.tenant_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found.")
    rec, err = inv.validate({**payload.model_dump(), "key": row.key})
    if err:
        raise HTTPException(status_code=422, detail=err)
    row.links_json = "[]"  # an edit replaces links instead of merging them
    row, _ = inv.upsert(db, principal.tenant_id, rec, "manual", principal.user_id)
    _audit(db, principal, "inventory.asset.saved", row.id, {"key": row.key, "created": False})
    db.commit()
    return inv.serialize(row)


@router.delete("/inventory/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: str, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(InventoryAsset).where(InventoryAsset.id == asset_id, InventoryAsset.tenant_id == principal.tenant_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found.")
    _audit(db, principal, "inventory.asset.deleted", row.id, {"key": row.key})
    db.delete(row)
    db.commit()


@router.post("/inventory/import")
def import_assets(payload: ImportIn, principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        rows = inv.parse(payload.format, payload.content)
        result = inv.import_rows(db, principal.tenant_id, rows)
    except (ValueError, UnicodeDecodeError) as e:  # json.JSONDecodeError is a ValueError
        raise HTTPException(status_code=422, detail=str(e)) from e
    _audit(db, principal, "inventory.imported", principal.tenant_id,
           {"format": payload.format, **{k: result[k] for k in ("created", "updated", "error_count")}})
    db.commit()
    return result


@router.post("/inventory/sync")
def sync_assets(principal: Principal = Depends(require_roles(*WRITE)), db: Session = Depends(get_db)):
    """Merge assets the platform already knows (digital twin, exposure findings, repositories with code decoys)."""
    set_tenant_rls_context(db, principal.tenant_id)
    result = inv.sync_from_platform(db, principal.tenant_id)
    _audit(db, principal, "inventory.synced", principal.tenant_id, result)
    db.commit()
    return result


@router.get("/placement")
def get_placement(
    budget: int = Query(default=5, ge=1, le=25),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    return inv.build_plan(db, principal.tenant_id, budget, _templates)

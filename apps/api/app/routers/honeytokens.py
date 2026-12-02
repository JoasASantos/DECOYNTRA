"""Honeytoken manager: typed bait credentials created in batches, planted anywhere, expired or revoked."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from honeytokens import KINDS
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import CanaryToken, DeceptionAsset, IntegrationConnector, InventoryAsset
from app.db.session import get_db, set_tenant_rls_context
from app.services import aws_honeytokens
from app.services.audit import record_audit_event
from integration_connectors import ConnectorError
from app.services.canaries import create_honeytokens, honeytoken_status, serialize_honeytoken

router = APIRouter(prefix="/honeytokens", tags=["Honeytokens"])
Kind = Literal["api_key", "aws_key", "db_url", "login", "jwt", "canary"]
assert set(KINDS) == set(Kind.__args__)  # type: ignore[attr-defined]


class CreateHoneytokens(BaseModel):
    kind: Kind
    count: int = Field(default=1, ge=1, le=50)
    label: str = Field(min_length=1, max_length=200)
    planted_in: str = Field(min_length=1, max_length=255, description="Where it will be placed, e.g. a vault path or repo")
    lure_asset_id: str | None = None
    inventory_asset_id: str | None = None
    username: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    prefix: str = Field(default="svc", max_length=10)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    provider: Literal["synthetic", "aws"] = "synthetic"
    connector_id: str | None = None


def _lure_url(lure: DeceptionAsset | None) -> str:
    base = settings.decoy_public_base_url.rstrip("/")
    return f"{base}{lure.endpoint_path}" if lure else base


@router.get("")
def list_honeytokens(
    status_filter: Literal["all", "active", "triggered", "expired", "revoked"] = Query(default="all", alias="status"),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(CanaryToken).where(CanaryToken.tenant_id == principal.tenant_id,
                                                CanaryToken.origin_kind == "honeytoken")
                      .order_by(desc(CanaryToken.issued_at)).limit(500)).all()
    lures = dict(db.execute(select(DeceptionAsset.id, DeceptionAsset.name).where(DeceptionAsset.tenant_id == principal.tenant_id)).all())
    now = datetime.now(timezone.utc)
    counts: dict[str, int] = {"active": 0, "triggered": 0, "expired": 0, "revoked": 0}
    items = []
    for r in rows:
        st = honeytoken_status(r, now)
        counts[st] += 1
        if status_filter in ("all", st):
            items.append(serialize_honeytoken(r, lures.get(r.asset_id)))
    return {"summary": counts, "items": items, "kinds": list(KINDS)}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create(
    payload: CreateHoneytokens,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    lure = None
    if payload.lure_asset_id:
        lure = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == payload.lure_asset_id,
                                                       DeceptionAsset.tenant_id == principal.tenant_id)).first()
        if lure is None:
            raise HTTPException(status_code=404, detail="Lure not found.")
    if payload.inventory_asset_id and not db.scalars(select(InventoryAsset.id).where(
            InventoryAsset.id == payload.inventory_asset_id, InventoryAsset.tenant_id == principal.tenant_id)).first():
        raise HTTPException(status_code=404, detail="Inventory asset not found.")
    expires = datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days) if payload.expires_in_days else None
    if payload.provider == "aws":
        if payload.kind != "aws_key":
            raise HTTPException(status_code=422, detail="Provider-native tokens are AWS access keys (kind aws_key).")
        if lure is None:
            raise HTTPException(status_code=422, detail="Choose the lure that detections from AWS are filed under.")
        conn = db.scalars(select(IntegrationConnector).where(IntegrationConnector.id == payload.connector_id,
                                                             IntegrationConnector.tenant_id == principal.tenant_id,
                                                             IntegrationConnector.connector_type == "aws")).first()
        if conn is None:
            raise HTTPException(status_code=404, detail="AWS connector not found. Add one under Integrations.")
        try:
            rows = await aws_honeytokens.create(
                db, principal.tenant_id, conn, count=min(payload.count, 10), label=payload.label.strip(),
                planted_in=payload.planted_in.strip(), created_by=principal.user_id, lure=lure, expires_at=expires,
                inventory_asset_id=payload.inventory_asset_id)
        except ConnectorError as exc:
            db.rollback()
            raise HTTPException(status_code=502, detail=f"AWS refused: {exc}") from exc
    else:
        rows = create_honeytokens(
            db, principal.tenant_id, kind=payload.kind, count=payload.count, label=payload.label.strip(),
            planted_in=payload.planted_in.strip(), created_by=principal.user_id, lure_url=_lure_url(lure),
            lure_asset_id=lure.id if lure else None, username=payload.username, prefix=payload.prefix,
            expires_at=expires, inventory_asset_id=payload.inventory_asset_id,
        )
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="honeytokens.created", resource_type="honeytoken", resource_id=rows[0].id,
                       details={"kind": payload.kind, "provider": payload.provider, "count": len(rows), "planted_in": payload.planted_in,
                                "lure_asset_id": payload.lure_asset_id, "expires_at": expires.isoformat() if expires else None})
    db.commit()
    return {"items": [serialize_honeytoken(r, lure.name if lure else None) for r in rows]}


@router.post("/aws/check")
async def check_aws_now(
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Look up CloudTrail for every active AWS honeytoken now, instead of waiting for the poller."""
    return await aws_honeytokens.poll_tenant(db, principal.tenant_id)


@router.post("/{token_id}/revoke")
async def revoke(
    token_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Retire a honeytoken (for example, removed from where it was planted). Later use no longer raises detections."""
    set_tenant_rls_context(db, principal.tenant_id)
    row = db.scalars(select(CanaryToken).where(CanaryToken.id == token_id, CanaryToken.tenant_id == principal.tenant_id,
                                               CanaryToken.origin_kind == "honeytoken")).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Honeytoken not found.")
    if row.revoked_at:
        raise HTTPException(status_code=409, detail="Already revoked.")
    provider = await aws_honeytokens.delete_at_provider(db, row)
    row.revoked_at = datetime.now(timezone.utc)
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="honeytokens.revoked", resource_type="honeytoken", resource_id=row.id,
                       details={"kind": row.kind, "label": row.label, "provider_cleanup": provider})
    db.commit()
    return {**serialize_honeytoken(row), "provider_cleanup": provider}

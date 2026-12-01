"""Deception adaptations: apply a recommendation, measure its effect, revert it."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionAdaptation, DeceptionAsset
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CounterAgentConfig
from app.services.adaptation_measure import apply_counter_agent, measure, serialize

router = APIRouter(prefix="/adaptations", tags=["Adaptive deception"])


class ApplyAdaptation(BaseModel):
    asset_id: str
    config: CounterAgentConfig
    recommendation_id: str | None = Field(default=None, max_length=64)
    title: str = Field(default="", max_length=240)
    window_hours: int = Field(default=24, ge=1, le=24 * 14)


def _asset(db: Session, tenant_id: str, asset_id: str) -> DeceptionAsset:
    a = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == tenant_id)).first()
    if a is None:
        raise HTTPException(status_code=404, detail="Lure not found.")
    return a


@router.get("")
def list_adaptations(
    asset_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    stmt = select(DeceptionAdaptation).where(DeceptionAdaptation.tenant_id == principal.tenant_id)
    if asset_id:
        stmt = stmt.where(DeceptionAdaptation.asset_id == asset_id)
    rows = db.scalars(stmt.order_by(desc(DeceptionAdaptation.applied_at)).limit(limit)).all()
    names = dict(db.execute(select(DeceptionAsset.id, DeceptionAsset.name).where(DeceptionAsset.tenant_id == principal.tenant_id)).all())
    items = [serialize(a, names.get(a.asset_id), measure(db, a)) for a in rows]
    verdicts: dict[str, int] = {}
    for it in items:
        key = it["measurement"]["status"] if it["measurement"]["status"] != "measured" else it["measurement"]["verdict"]
        verdicts[key] = verdicts.get(key, 0) + 1
    return {"summary": verdicts, "items": items}


@router.post("", status_code=status.HTTP_201_CREATED)
async def apply_adaptation(
    payload: ApplyAdaptation,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = _asset(db, principal.tenant_id, payload.asset_id)
    a = await apply_counter_agent(
        db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value, asset=asset,
        config=payload.config.model_dump(), source="recommendation" if payload.recommendation_id else "manual",
        recommendation_id=payload.recommendation_id, title=payload.title, window_hours=payload.window_hours,
    )
    db.commit()
    return serialize(a, asset.name, measure(db, a))


@router.post("/{adaptation_id}/revert")
async def revert_adaptation(
    adaptation_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Restore the configuration from before this adaptation. The revert is itself a measured adaptation."""
    set_tenant_rls_context(db, principal.tenant_id)
    a = db.scalars(select(DeceptionAdaptation).where(DeceptionAdaptation.id == adaptation_id,
                                                     DeceptionAdaptation.tenant_id == principal.tenant_id)).first()
    if a is None:
        raise HTTPException(status_code=404, detail="Adaptation not found.")
    if a.reverted_at:
        raise HTTPException(status_code=409, detail="Already reverted.")
    before = json.loads(a.before_json or "{}")
    if not before:
        raise HTTPException(status_code=409, detail="There is no earlier configuration to restore.")
    asset = _asset(db, principal.tenant_id, a.asset_id)
    revert = await apply_counter_agent(
        db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value, asset=asset,
        config=CounterAgentConfig(**before).model_dump(), source="revert", title=f"Revert: {a.title}",
        window_hours=a.window_hours,
    )
    a.reverted_at = datetime.now(timezone.utc)
    a.reverted_by_adaptation = revert.id
    db.commit()
    return {"reverted": a.id, "revert_adaptation": serialize(revert, asset.name, measure(db, revert))}

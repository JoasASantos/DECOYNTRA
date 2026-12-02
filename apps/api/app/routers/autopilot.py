"""Autopilot for adaptive deception: policy, decision log and on-demand guardrail check."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import AutopilotDecision, DeceptionAsset
from app.db.session import get_db, set_tenant_rls_context
from app.services import autopilot, change_requests

router = APIRouter(prefix="/autopilot", tags=["Adaptive deception"])


class ContainPolicy(BaseModel):
    enabled: bool = False
    on_canary_reuse: bool = True
    on_honeytoken: bool = True
    after_engaged_minutes: int = Field(default=0, ge=0, le=24 * 60)
    connector_ids: list[str] = Field(default_factory=list, max_length=5)
    allowlist: list[str] = Field(default_factory=list, max_length=200)
    block_non_global: bool = False
    daily_cap: int = Field(default=10, ge=1, le=200)

    @field_validator("allowlist")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        import ipaddress

        out = []
        for c in v:
            try:
                out.append(str(ipaddress.ip_network(c.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"'{c}' is not an address or network") from exc
        return out


class PolicyUpdate(BaseModel):
    mode: Literal["off", "dry_run", "auto"]
    allowed: list[str] = Field(default_factory=lambda: list(autopilot.DEFAULTS["allowed"]), max_length=10)
    min_confidence: float = Field(default=0.7, ge=0.5, le=1.0)
    cooldown_hours: int = Field(default=24, ge=1, le=24 * 14)
    daily_budget: int = Field(default=5, ge=1, le=50)
    auto_revert_on_worse: bool = True
    window_hours: int = Field(default=24, ge=1, le=24 * 14)
    excluded_asset_ids: list[str] = Field(default_factory=list, max_length=500)
    contain: ContainPolicy | None = None


def _names(db: Session, tenant_id: str) -> dict[str, str]:
    return dict(db.execute(select(DeceptionAsset.id, DeceptionAsset.name).where(DeceptionAsset.tenant_id == tenant_id)).all())


@router.get("")
async def get_autopilot(
    limit: int = Query(default=30, ge=1, le=200),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    settled = await autopilot.enforce_guardrails(db, principal.tenant_id)
    if settled:
        db.commit()
    names = _names(db, principal.tenant_id)
    rows = db.scalars(select(AutopilotDecision).where(AutopilotDecision.tenant_id == principal.tenant_id)
                      .order_by(desc(AutopilotDecision.created_at)).limit(limit)).all()
    return {
        "policy": autopilot.load_policy(db, principal.tenant_id),
        "eligible": [{"id": k, "title": v} for k, v in autopilot.ELIGIBLE.items()],
        "stats": autopilot.stats(db, principal.tenant_id),
        "decisions": [autopilot.serialize_decision(d, names.get(d.asset_id)) for d in rows],
    }


@router.put("/policy")
def update_policy(
    payload: PolicyUpdate,
    response: Response,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    """Only administrators decide what may change without a human."""
    set_tenant_rls_context(db, principal.tenant_id)
    data = payload.model_dump()
    mode = data.pop("mode")
    known = set(_names(db, principal.tenant_id))
    data["excluded_asset_ids"] = [a for a in data["excluded_asset_ids"] if a in known]
    if data.get("contain") is None:
        data.pop("contain", None)  # keep the stored containment policy
    else:
        from app.db.models import IntegrationConnector

        ours = set(db.scalars(select(IntegrationConnector.id).where(IntegrationConnector.tenant_id == principal.tenant_id)))
        data["contain"]["connector_ids"] = [c for c in data["contain"]["connector_ids"] if c in ours]
    if mode == "auto":  # changes without a human in the loop: four-eyes when the platform quorum is above 1
        cr = change_requests.gate(db, principal, "autopilot_auto", "autopilot", {"mode": mode, "config": data},
                                  f"Autopilot to auto: {len(data['allowed'])} change types, confidence ≥ {round(data['min_confidence'] * 100)}%, "
                                  f"{data['daily_budget']}/day"
                                  + (", contains agents automatically" if (data.get("contain") or autopilot.load_policy(db, principal.tenant_id)["contain"])["enabled"] else ""))
        if cr is not None:
            db.commit()
            response.status_code = 202
            return {**autopilot.load_policy(db, principal.tenant_id), "change_request": change_requests.serialize(cr)}
    policy = autopilot.save_policy(db, principal.tenant_id, principal.user_id, principal.role.value, mode, data)
    db.commit()
    return policy

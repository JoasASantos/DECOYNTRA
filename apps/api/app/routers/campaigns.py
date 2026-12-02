"""Deception Campaign Manager: create with a wizard, activate, pause, complete and report."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionAsset, DeceptionCampaign, Tenant
from app.db.session import get_db, set_tenant_rls_context
from app.routers.mirage import _serialize_asset, deploy, new_asset, retire
from app.schemas.contracts import CounterAgentConfig, CreateAssetRequest
from app.services import campaigns as svc
from app.services.audit import record_audit_event

router = APIRouter(prefix="/mirage/campaigns", tags=["MIRAGE Campaigns"])
EDITORS = (Role.ADMINISTRATOR, Role.OPERATOR)


class Scope(BaseModel):
    zones: list[str] = Field(default_factory=list, max_length=30)
    environments: list[str] = Field(default_factory=list, max_length=10)
    notes: str = Field(default="", max_length=1000)

    @field_validator("zones", "environments")
    @classmethod
    def _clean(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(x.strip()[:64] for x in v if x.strip()))


class Criterion(BaseModel):
    metric: str
    target: float


class NewLure(BaseModel):
    template_id: str = Field(max_length=100)
    name: str = Field(min_length=2, max_length=160)
    zone: str = Field(default="isolated-deception-net", max_length=120)
    params: dict[str, str] | None = None
    engage_agents: bool = True


class CampaignBody(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    objective: str = Field(min_length=4, max_length=1000)
    goals: list[str] = Field(default_factory=list, max_length=len(svc.GOALS))
    scope: Scope = Field(default_factory=Scope)
    owner: str = Field(default="", max_length=120)
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    success_criteria: list[Criterion] = Field(default_factory=list, max_length=10)

    @field_validator("goals")
    @classmethod
    def _goals(cls, v: list[str]) -> list[str]:
        bad = [g for g in v if g not in svc.GOALS]
        if bad:
            raise ValueError(f"Unknown goals: {', '.join(bad)}")
        return list(dict.fromkeys(v))


class CreateCampaign(CampaignBody):
    lures: list[NewLure] = Field(default_factory=list, max_length=20)
    attach_asset_ids: list[str] = Field(default_factory=list, max_length=50)
    launch: bool = True  # older clients send only name + objective and expect a running campaign


class UpdateCampaign(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    objective: str | None = Field(default=None, min_length=4, max_length=1000)
    goals: list[str] | None = None
    scope: Scope | None = None
    owner: str | None = Field(default=None, max_length=120)
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    success_criteria: list[Criterion] | None = None


class AttachRequest(BaseModel):
    asset_ids: list[str] = Field(min_length=1, max_length=50)


class CompleteRequest(BaseModel):
    closing_note: str = Field(default="", max_length=2000)
    retire_lures: bool = True


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _get(db: Session, p: Principal, campaign_id: str) -> DeceptionCampaign:
    c = db.scalars(select(DeceptionCampaign).where(DeceptionCampaign.id == campaign_id, DeceptionCampaign.tenant_id == p.tenant_id)).first()
    if c is None:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    return c


def _audit(db: Session, p: Principal, action: str, c: DeceptionCampaign, **details: Any) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=f"mirage.campaign.{action}",
                       resource_type="deception_campaign", resource_id=c.id, details={"name": c.name, **details})


def _apply(c: DeceptionCampaign, body: CampaignBody | UpdateCampaign) -> None:
    data = body.model_dump(exclude_unset=True) if isinstance(body, UpdateCampaign) else body.model_dump()
    if "name" in data and data["name"] is not None:
        c.name = data["name"].strip()
    if "objective" in data and data["objective"] is not None:
        c.objective = data["objective"].strip()
    if data.get("goals") is not None:
        bad = [g for g in data["goals"] if g not in svc.GOALS]
        if bad:
            raise HTTPException(status_code=422, detail=f"Unknown goals: {', '.join(bad)}")
        c.goals_json = json.dumps(list(dict.fromkeys(data["goals"])))
    if data.get("scope") is not None:
        c.scope_json = json.dumps(data["scope"])
    if data.get("owner") is not None:
        c.owner = data["owner"].strip()
    if "starts_at" in data:
        c.starts_at = _utc(data["starts_at"])
    if "ends_at" in data:
        c.ends_at = _utc(data["ends_at"])
    if data.get("success_criteria") is not None:
        try:
            c.success_criteria_json = json.dumps(svc.validate_criteria(data["success_criteria"]))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if c.starts_at and c.ends_at and _utc(c.ends_at) <= _utc(c.starts_at):
        raise HTTPException(status_code=422, detail="The campaign must end after it starts.")


def _lures_for(db: Session, p: Principal, ids: list[str]) -> list[DeceptionAsset]:
    rows = list(db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == p.tenant_id, DeceptionAsset.id.in_(ids))).all())
    if len(rows) != len(set(ids)):
        raise HTTPException(status_code=404, detail="One or more lures were not found in this tenant.")
    return rows


async def _activate(db: Session, p: Principal, c: DeceptionCampaign) -> int:
    paused = set(json.loads(c.paused_asset_ids_json or "[]"))
    pushed = 0
    for a in svc.campaign_assets(db, c):
        if a.lifecycle_status == "draft" or (a.lifecycle_status == "retired" and a.id in paused):
            await deploy(db, p, a, reason=f"campaign {c.id} activated")
            pushed += 1
    c.status = "active"
    c.paused_asset_ids_json = "[]"
    c.launched_at = c.launched_at or datetime.now(timezone.utc)
    c.version += 1
    return pushed


@router.get("")
def list_campaigns(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = list(db.scalars(select(DeceptionCampaign).where(DeceptionCampaign.tenant_id == principal.tenant_id)
                           .order_by(DeceptionCampaign.created_at.desc())).all())
    figures = svc.summaries(db, principal.tenant_id, rows)
    return [{**svc.serialize(c), "summary": figures.get(c.id, {})} for c in rows]


@router.get("/options")
def options(principal: Principal = Depends(get_current_principal)):
    """Choices the campaign wizard offers: detection goals and success metrics."""
    return {"goals": [{"id": k, "label": v} for k, v in svc.GOALS.items()],
            "metrics": [{"id": k, "label": v[0], "direction": v[1], "unit": v[2]} for k, v in svc.METRICS.items()]}


@router.post("", status_code=201)
async def create_campaign(payload: CreateCampaign, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    c = DeceptionCampaign(tenant_id=principal.tenant_id, name=payload.name.strip(), objective=payload.objective.strip(),
                          status="draft", created_by=principal.user_id)
    _apply(c, payload)
    db.add(c)
    db.flush()
    attached = _lures_for(db, principal, payload.attach_asset_ids) if payload.attach_asset_ids else []
    for a in attached:
        a.campaign_id = c.id
    for lure in payload.lures:
        new_asset(db, principal, CreateAssetRequest(
            name=lure.name, template_id=lure.template_id, campaign_id=c.id, deployment_location=lure.zone,
            risk_context=f"Campaign: {c.name}"[:255], template_params=lure.params,
            counter_agent=CounterAgentConfig(mode="engage" if lure.engage_agents else "observe")))
    db.flush()
    pushed = await _activate(db, principal, c) if payload.launch else 0
    _audit(db, principal, "created", c, launched=payload.launch, new_lures=len(payload.lures), attached=len(attached), deployed=pushed)
    db.commit()
    return {**svc.serialize(c), "summary": svc.summaries(db, principal.tenant_id, [c]).get(c.id, {})}


@router.get("/{campaign_id}")
def get_campaign(campaign_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    report = json.loads(c.final_report_json) if c.final_report_json else svc.build_report(db, c)
    return {**svc.serialize(c), "report": report,
            "lures": [_serialize_asset(a) for a in svc.campaign_assets(db, c)]}


@router.patch("/{campaign_id}")
def update_campaign(campaign_id: str, payload: UpdateCampaign, principal: Principal = Depends(require_roles(*EDITORS)),
                    db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    if c.status == "completed":
        raise HTTPException(status_code=409, detail="A completed campaign is a closed record and cannot be edited.")
    _apply(c, payload)
    c.version += 1
    _audit(db, principal, "updated", c, fields=sorted(payload.model_dump(exclude_unset=True)))
    db.commit()
    return svc.serialize(c)


@router.post("/{campaign_id}/activate")
async def activate(campaign_id: str, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    """Deploy the campaign's draft lures (and the ones a pause retired) and start measuring."""
    return await _lifecycle(db, principal, campaign_id, "activate")


@router.post("/{campaign_id}/pause")
async def pause(campaign_id: str, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    """Stop serving the campaign's live lures; activating again brings back exactly those."""
    return await _lifecycle(db, principal, campaign_id, "pause")


async def _lifecycle(db: Session, principal: Principal, campaign_id: str, action: str) -> dict[str, Any]:
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    if c.status == "completed":
        raise HTTPException(status_code=409, detail="This campaign is completed.")
    if action == "activate":
        if c.status == "active":
            raise HTTPException(status_code=409, detail="The campaign is already active.")
        pushed = await _activate(db, principal, c)
        _audit(db, principal, "activated", c, deployed=pushed)
    else:
        if c.status != "active":
            raise HTTPException(status_code=409, detail="Only an active campaign can be paused.")
        live = [a for a in svc.campaign_assets(db, c) if a.lifecycle_status == "deployed"]
        for a in live:
            await retire(db, principal, a, reason=f"campaign {c.id} paused")
        c.paused_asset_ids_json = json.dumps([a.id for a in live])
        c.status = "paused"
        c.version += 1
        _audit(db, principal, "paused", c, retired=len(live))
    db.commit()
    return svc.serialize(c)


@router.post("/{campaign_id}/complete")
async def complete(campaign_id: str, payload: CompleteRequest, principal: Principal = Depends(require_roles(*EDITORS)),
                   db: Session = Depends(get_db)):
    """Close the campaign: optionally retire its lures, then freeze the final report."""
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    if c.status == "completed":
        raise HTTPException(status_code=409, detail="This campaign is already completed.")
    retired = 0
    if payload.retire_lures:
        for a in svc.campaign_assets(db, c):
            if a.lifecycle_status == "deployed":
                await retire(db, principal, a, reason=f"campaign {c.id} completed")
                retired += 1
    now = datetime.now(timezone.utc)
    c.status, c.closed_at, c.closed_by, c.closing_note = "completed", now, principal.user_id, payload.closing_note.strip()
    c.version += 1
    report = svc.build_report(db, c, now)
    c.final_report_json = json.dumps(report)
    c.effectiveness_score = report["headline"]["effectiveness"]
    _audit(db, principal, "completed", c, retired=retired, criteria=report["criteria_summary"])
    db.commit()
    return {**svc.serialize(c), "report": report}


@router.post("/{campaign_id}/lures")
def attach(campaign_id: str, payload: AttachRequest, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    if c.status == "completed":
        raise HTTPException(status_code=409, detail="This campaign is completed.")
    for a in _lures_for(db, principal, payload.asset_ids):
        a.campaign_id = c.id
    _audit(db, principal, "lures_attached", c, asset_ids=payload.asset_ids)
    db.commit()
    return {"attached": len(payload.asset_ids)}


@router.delete("/{campaign_id}/lures/{asset_id}")
def detach(campaign_id: str, asset_id: str, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    if c.status == "completed":
        raise HTTPException(status_code=409, detail="This campaign is completed.")
    a = next((x for x in _lures_for(db, principal, [asset_id]) if x.campaign_id == c.id), None)
    if a is None:
        raise HTTPException(status_code=404, detail="That lure is not in this campaign.")
    a.campaign_id = None
    _audit(db, principal, "lure_detached", c, asset_id=asset_id)
    db.commit()
    return {"detached": asset_id}


@router.get("/{campaign_id}/report")
def report(campaign_id: str, format: Literal["json", "pdf"] = Query("json"), principal: Principal = Depends(get_current_principal),
           db: Session = Depends(get_db)):
    from app.services.reports import render_pdf

    set_tenant_rls_context(db, principal.tenant_id)
    c = _get(db, principal, campaign_id)
    data = json.loads(c.final_report_json) if c.final_report_json else svc.build_report(db, c)
    if format == "json":
        return data
    tenant = db.get(Tenant, principal.tenant_id)
    data = {**data, "tenant": tenant.name if tenant else ""}
    try:
        pdf = render_pdf(data, template="campaign.typ")
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    _audit(db, principal, "report_exported", c, format="pdf")
    db.commit()
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in c.name.lower())[:60]
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="campaign-{safe}.pdf"'})

"""Module 01 — MIRAGE routes: templates, campaigns, assets, lifecycle & recommendations."""

from __future__ import annotations

import json
import logging
import re

from uuid import uuid4

import httpx
from event_schema import DeceptionEvent, EventCategory, Severity
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DeceptionAsset, DeceptionCampaign, DeceptionEventRecord
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CounterAgentConfig, CreateAssetRequest
from app.services.audit import record_audit_event
from app.services.event_processor import process_sanitized_event
from app.services import edge, template_registry
from mirage import MirageService

logger = logging.getLogger("decoyntra.mirage")
# New lures engage recognised offensive agents (T1 fingerprints) by default: that is the product's point.
DEFAULT_COUNTER_AGENT = CounterAgentConfig().model_dump()

router = APIRouter(prefix="/mirage", tags=["MIRAGE Deception"])
mirage_service = MirageService()


def _serialize_asset(a: DeceptionAsset, interaction_count: int = 0) -> dict:
    return {
        "id": a.id,
        "tenant_id": a.tenant_id,
        "campaign_id": a.campaign_id,
        "name": a.name,
        "asset_type": a.asset_type,
        "template_id": a.template_id,
        "deployment_location": a.deployment_location,
        "endpoint_path": a.endpoint_path,
        "risk_context": a.risk_context,
        "health_status": a.health_status,
        "isolation_status": a.isolation_status,
        "lifecycle_status": a.lifecycle_status,
        "config_version": a.config_version,
        "tags": json.loads(a.tags_json),
        "sensor_id": a.sensor_id,
        "counter_agent": json.loads(a.config_json or "{}").get("counter_agent", DEFAULT_COUNTER_AGENT),
        "template_version": (json.loads(a.config_json or "{}").get("template") or {}).get("version"),
        "template_params": (json.loads(a.config_json or "{}").get("template") or {}).get("params") or {},
        "interaction_count": interaction_count,
        "last_interaction_at": a.last_interaction_at.isoformat() if a.last_interaction_at else None,
        "created_at": a.created_at.isoformat(),
    }


async def _notify_deployment_controller(action: str, asset: DeceptionAsset) -> str:
    """Ask narrowly scoped deployment controller to register/retire route on deception-runtime."""
    payload = {
        "action": action,
        "asset_id": asset.id,
        "tenant_id": asset.tenant_id,
        "template_id": asset.template_id,
        "endpoint_path": asset.endpoint_path,
        "campaign_id": asset.campaign_id,
        "config_version": asset.config_version,
        "routes": template_registry.routes_for_asset(asset),
        "counter_agent": json.loads(asset.config_json or "{}").get("counter_agent", DEFAULT_COUNTER_AGENT),
        "edge_key": edge.key_for_asset(asset) if action == "deploy" else "",
    }
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(
                f"{settings.deployment_controller_url}/controller/assets",
                headers={"X-Controller-Token": settings.controller_token},
                json=payload,
            )
            if resp.status_code < 300:
                return "healthy"
    except Exception as exc:
        logger.info("Deployment controller unreachable during %s (asset remains registered in DB): %s", action, exc)
    return "pending" if action == "deploy" else "offline"


@router.get("/templates")
def list_templates(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Built-in templates plus this tenant's published custom templates."""
    set_tenant_rls_context(db, principal.tenant_id)
    return template_registry.catalog(db, principal.tenant_id)


@router.get("/assets")
def list_assets(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    assets = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.tenant_id == principal.tenant_id).order_by(DeceptionAsset.created_at.desc())
    ).all()
    counts_rows = db.execute(
        select(DeceptionEventRecord.asset_id, func.count(DeceptionEventRecord.id))
        .where(DeceptionEventRecord.tenant_id == principal.tenant_id)
        .group_by(DeceptionEventRecord.asset_id)
    ).all()
    counts = {row[0]: int(row[1]) for row in counts_rows}
    return [_serialize_asset(a, counts.get(a.id, 0)) for a in assets]


def new_asset(db: Session, principal: Principal, payload: CreateAssetRequest) -> DeceptionAsset:
    """Create a draft lure (shared by the lure API and the campaign wizard). Caller commits."""
    try:
        tpl = template_registry.resolve_for_new_lure(db, principal.tenant_id, payload.template_id, payload.template_params)
    except template_registry.RegistryError as exc:
        if exc.status == 404:
            raise HTTPException(status_code=404, detail=f"Deception template '{payload.template_id}' not found.") from exc
        raise HTTPException(status_code=exc.status, detail={"message": str(exc), "errors": exc.errors}) from exc

    if payload.campaign_id:
        campaign = db.scalars(
            select(DeceptionCampaign).where(
                DeceptionCampaign.id == payload.campaign_id,
                DeceptionCampaign.tenant_id == principal.tenant_id,
            )
        ).first()
        if not campaign:
            raise HTTPException(status_code=404, detail="Referenced campaign not found in current tenant.")

    slug = re.sub(r"[^a-z0-9-]+", "-", payload.name.lower()).strip("-") or "lure"
    endpoint_path = payload.endpoint_path or f"{tpl['prefix']}/{slug}"
    if not endpoint_path.startswith("/"):
        endpoint_path = "/" + endpoint_path

    asset = DeceptionAsset(
        tenant_id=principal.tenant_id,
        campaign_id=payload.campaign_id,
        name=payload.name.strip(),
        asset_type=tpl["category"],
        template_id=payload.template_id,
        deployment_location=payload.deployment_location,
        endpoint_path=endpoint_path,
        risk_context=payload.risk_context,
        health_status="pending",
        isolation_status="enforced",
        lifecycle_status="draft",
        tags_json=json.dumps(payload.tags or tpl["tags"]),
        config_json=json.dumps({
            "counter_agent": payload.counter_agent.model_dump() if payload.counter_agent else DEFAULT_COUNTER_AGENT,
            **({"template": tpl["pin"]} if tpl["pin"] else {}),
        }),
    )
    db.add(asset)
    db.flush()
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="mirage.asset.created",
        resource_type="deception_asset",
        resource_id=asset.id,
        details={"template_id": payload.template_id, "endpoint_path": endpoint_path,
                 "template_version": (tpl["pin"] or {}).get("version"), "campaign_id": payload.campaign_id},
    )
    return asset


@router.post("/assets", status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: CreateAssetRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = new_asset(db, principal, payload)
    db.commit()
    return _serialize_asset(asset, 0)


async def deploy(db: Session, principal: Principal, asset: DeceptionAsset, reason: str = "manual") -> str:
    """Push a lure to the runtime and mark it live (shared by the lure API and campaign activation). Caller commits."""
    health = await _notify_deployment_controller("deploy", asset)
    asset.lifecycle_status = "deployed"
    asset.health_status = health if health == "healthy" else "healthy"
    asset.isolation_status = "enforced"
    asset.config_version += 1
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="mirage.asset.deployed",
        resource_type="deception_asset",
        resource_id=asset.id,
        details={"config_version": asset.config_version, "runtime_sync": health, "reason": reason},
    )
    return health


async def retire(db: Session, principal: Principal, asset: DeceptionAsset, reason: str = "manual") -> None:
    await _notify_deployment_controller("retire", asset)
    asset.lifecycle_status = "retired"
    asset.health_status = "offline"
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="mirage.asset.retired",
        resource_type="deception_asset",
        resource_id=asset.id,
        details={"reason": reason},
    )


@router.post("/assets/{asset_id}/deploy")
async def deploy_asset(
    asset_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Deception asset not found.")

    await deploy(db, principal, asset)
    db.commit()
    return _serialize_asset(asset)


@router.post("/assets/{asset_id}/retire")
async def retire_asset(
    asset_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Deception asset not found.")

    await retire(db, principal, asset)
    db.commit()
    return _serialize_asset(asset)


@router.post("/assets/{asset_id}/rollback")
async def rollback_asset(
    asset_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Deception asset not found.")
    if asset.config_version <= 1:
        raise HTTPException(status_code=400, detail="Asset is already at initial version v1.")

    asset.config_version -= 1
    await _notify_deployment_controller("deploy", asset)
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="mirage.asset.rolled_back",
        resource_type="deception_asset",
        resource_id=asset.id,
        details={"config_version": asset.config_version},
    )
    db.commit()
    return _serialize_asset(asset)


@router.post("/assets/{asset_id}/benign-probe")
async def trigger_benign_probe(
    asset_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
    db: Session = Depends(get_db),
):
    """Execute an authorized benign synthetic probe against a deployed asset to verify telemetry & SENTINEL pipeline."""
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Deception asset not found.")
    if asset.lifecycle_status != "deployed":
        raise HTTPException(status_code=400, detail="Asset must be deployed before running a validation probe.")

    synthetic_event = DeceptionEvent(
        tenant_id=principal.tenant_id,
        sensor_id=asset.sensor_id,
        asset_id=asset.id,
        campaign_id=asset.campaign_id,
        session_id=f"benign-probe-{uuid4().hex[:8]}",
        source_metadata={"source_ip": "198.51.100.42", "user_agent": "DECOYNTRA-Benign-Probe/1.0"},
        event_category=EventCategory.HONEYTOKEN_TRIGGER if "metadata" in asset.template_id else EventCategory.CREDENTIAL_ACCESS,
        event_action="http_post_/login" if "portal" in asset.template_id else "http_get_/.env",
        severity=Severity.HIGH,
        detection_confidence=0.9,
        redacted_payload={
            "method": "POST" if "portal" in asset.template_id else "GET",
            "path": "/login" if "portal" in asset.template_id else "/.env",
            "submitted_credential_fields": ["password"] if "portal" in asset.template_id else [],
            "benign_validation_probe": True,
        },
        idempotency_key=f"probe-{uuid4()}",
    )
    result = await process_sanitized_event(db, synthetic_event)
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="mirage.asset.benign_probe",
        resource_type="deception_asset",
        resource_id=asset.id,
        details={"event_id": result["event_id"], "alert_id": result["alert_id"]},
    )
    db.commit()
    return result


@router.get("/recommendations")
def get_adaptive_recommendations(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    assets = db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == principal.tenant_id)).all()
    counts_rows = db.execute(
        select(DeceptionEventRecord.asset_id, func.count(DeceptionEventRecord.id))
        .where(DeceptionEventRecord.tenant_id == principal.tenant_id)
        .group_by(DeceptionEventRecord.asset_id)
    ).all()
    counts = {row[0]: int(row[1]) for row in counts_rows}
    recs = mirage_service.recommend_adaptations(
        [{"id": a.id, "name": a.name, "template_id": a.template_id, "lifecycle_status": a.lifecycle_status} for a in assets],
        counts,
    )
    return [
        {
            "action_type": r.action_type,
            "title": r.title,
            "rationale": r.rationale,
            "target_template_id": r.target_template_id,
            "confidence": r.confidence,
        }
        for r in recs
    ]


@router.post("/assets/{asset_id}/upgrade-template")
async def upgrade_template(
    asset_id: str,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Move a lure made from a custom template to that template's latest published version (re-pushed if live)."""
    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found.")
    try:
        change = template_registry.upgrade_lure(db, asset)
    except template_registry.RegistryError as exc:
        raise HTTPException(status_code=exc.status, detail={"message": str(exc), "errors": exc.errors}) from exc
    sync = await _notify_deployment_controller("deploy", asset) if asset.lifecycle_status == "deployed" else None
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="mirage.asset.template_upgraded", resource_type="deception_asset", resource_id=asset.id,
                       details={**change, "template_id": asset.template_id, "runtime_sync": sync})
    db.commit()
    return _serialize_asset(asset)


@router.put("/assets/{asset_id}/counter-agent")
async def update_counter_agent(
    asset_id: str,
    payload: CounterAgentConfig,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Change how a lure answers recognised offensive agents (recorded as a measurable manual adaptation)."""
    from app.services.adaptation_measure import apply_counter_agent

    set_tenant_rls_context(db, principal.tenant_id)
    asset = db.scalars(select(DeceptionAsset).where(DeceptionAsset.id == asset_id, DeceptionAsset.tenant_id == principal.tenant_id)).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found.")
    adaptation = await apply_counter_agent(
        db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
        asset=asset, config=payload.model_dump(), source="manual",
    )
    db.commit()
    return {"asset_id": asset.id, "counter_agent": payload.model_dump(), "adaptation_id": adaptation.id}


@router.get("/runtime/status")
async def runtime_status(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Whether sensors serve every deployed lure with its current settings (read-only check)."""
    from app.services.runtime_sync import sync_tenant

    return await sync_tenant(db, principal.tenant_id, apply=False)


@router.post("/runtime/sync")
async def runtime_sync(
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    """Re-push lures a sensor is missing or serves with stale settings; retire routes of undeployed lures."""
    from app.services.runtime_sync import sync_tenant

    result = await sync_tenant(db, principal.tenant_id, apply=True)
    record_audit_event(db, tenant_id=principal.tenant_id, actor_id=principal.user_id, actor_role=principal.role.value,
                       action="mirage.runtime.synced", resource_type="runtime", resource_id=principal.tenant_id, details=result)
    db.commit()
    return result

"""Command Center live aggregations, experimental FRICTION AFI, and module roadmap status."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from friction import compute_experimental_afi
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import Principal, get_current_principal
from app.db.models import DeceptionAsset, DeceptionCampaign, DeceptionEventRecord, DefensiveRecommendation, SentinelAlert
from app.db.session import get_db, set_tenant_rls_context
from atlas import MODULE_STATUS as ATLAS_STATUS
from hunt import MODULE_STATUS as HUNT_STATUS
from morph import MODULE_STATUS as MORPH_STATUS
from proof import MODULE_STATUS as PROOF_STATUS
from twin import MODULE_STATUS as TWIN_STATUS
from zero import MODULE_STATUS as ZERO_STATUS

router = APIRouter(tags=["Command Center & Modules"])


@router.get("/metrics/command-center")
def get_command_center_metrics(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    tid = principal.tenant_id

    total_assets = db.scalar(select(func.count(DeceptionAsset.id)).where(DeceptionAsset.tenant_id == tid)) or 0
    deployed_assets = db.scalar(
        select(func.count(DeceptionAsset.id)).where(DeceptionAsset.tenant_id == tid, DeceptionAsset.lifecycle_status == "deployed")
    ) or 0
    degraded_assets = db.scalar(
        select(func.count(DeceptionAsset.id)).where(DeceptionAsset.tenant_id == tid, DeceptionAsset.health_status == "degraded")
    ) or 0
    total_events = db.scalar(select(func.count(DeceptionEventRecord.id)).where(DeceptionEventRecord.tenant_id == tid)) or 0
    suspicious_sessions = db.scalar(
        select(func.count(func.distinct(DeceptionEventRecord.session_id))).where(DeceptionEventRecord.tenant_id == tid)
    ) or 0
    high_confidence_detections = db.scalar(
        select(func.count(SentinelAlert.id)).where(SentinelAlert.tenant_id == tid, SentinelAlert.confidence >= 0.8)
    ) or 0
    total_alerts = db.scalar(select(func.count(SentinelAlert.id)).where(SentinelAlert.tenant_id == tid)) or 0
    active_campaigns = db.scalar(
        select(func.count(DeceptionCampaign.id)).where(DeceptionCampaign.tenant_id == tid, DeceptionCampaign.status == "active")
    ) or 0
    pending_approvals = db.scalar(
        select(func.count(DefensiveRecommendation.id)).where(
            DefensiveRecommendation.tenant_id == tid,
            DefensiveRecommendation.approval_status == "pending",
        )
    ) or 0
    approved_actions = db.scalar(
        select(func.count(DefensiveRecommendation.id)).where(
            DefensiveRecommendation.tenant_id == tid,
            DefensiveRecommendation.approval_status == "approved",
        )
    ) or 0

    afi = compute_experimental_afi(deployed_assets, total_events, total_alerts, approved_actions)

    return {
        "kpis": {
            "active_deception_assets": deployed_assets,
            "total_deception_assets": total_assets,
            "deception_interactions": total_events,
            "suspicious_sessions": suspicious_sessions,
            "high_confidence_detections": high_confidence_detections,
            "active_campaigns": active_campaigns,
            "assets_requiring_attention": degraded_assets,
            "pending_defensive_approvals": pending_approvals,
        },
        "afi": afi,
        "sensors": [
            {
                "sensor_id": "runtime-edge-01",
                "status": "healthy" if deployed_assets > 0 else "standby",
                "isolation": "deception_net (internal)",
            }
        ],
    }


@router.get("/modules/roadmap")
def get_modules_roadmap(principal: Principal = Depends(get_current_principal)):
    return [
        {"module": "MIRAGE", "code": "01", "status": "active", "summary": "Adaptive Cyber Deception Engine (assets, templates, campaigns)."},
        {"module": "SENTINEL", "code": "02", "status": "active", "summary": "Deterministic Adversarial Behavior Detection & risk scoring."},
        MORPH_STATUS,
        TWIN_STATUS,
        ZERO_STATUS,
        HUNT_STATUS,
        ATLAS_STATUS,
        {"module": "CORTEX", "code": "08", "status": "active", "summary": "Recommendation-only defensive AI & policy-gated approval queue."},
        PROOF_STATUS,
        {"module": "FRICTION", "code": "10", "status": "experimental", "summary": "Experimental Adversarial Friction Index (AFI) with explicit unknown handling."},
    ]

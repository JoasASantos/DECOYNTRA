"""Module 08 — CORTEX: Recommendation-only AI, per-tenant provider config & deterministic agent orchestration."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from cortex import AGENT_REGISTRY, CortexOrchestrator
from fastapi import APIRouter, Depends
from policy_engine import PolicyDecisionStatus, PolicyEvaluationRequest, evaluate_policy
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import AIExecutionLog, DeceptionAsset, DefensiveRecommendation, SentinelAlert, Tenant
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CortexAnalyzeRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/cortex", tags=["CORTEX Agents"])
orchestrator = CortexOrchestrator()


class UpdateCortexConfigRequest(BaseModel):
    provider: Literal["deterministic", "openai", "anthropic", "ollama"] = "deterministic"
    model: str = Field(default="decoyntra-deterministic-v1", min_length=2, max_length=120)
    token_budget: int = Field(default=2048, ge=256, le=16384)
    base_url: str = Field(default="", max_length=255)
    api_key: str | None = Field(default=None, max_length=255)


def _get_tenant_cortex_override(db: Session, tenant_id: str) -> dict:
    tenant = db.scalars(select(Tenant).where(Tenant.id == tenant_id)).first()
    if not tenant:
        return {}
    try:
        settings_obj = json.loads(tenant.settings_json or "{}")
        return settings_obj.get("cortex", {}) if isinstance(settings_obj, dict) else {}
    except Exception:
        return {}


@router.get("/config")
def get_cortex_config(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    override = _get_tenant_cortex_override(db, principal.tenant_id)
    return orchestrator.get_provider_config(override)


@router.put("/config")
def update_cortex_config(
    payload: UpdateCortexConfigRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    tenant = db.scalars(select(Tenant).where(Tenant.id == principal.tenant_id)).first()
    if not tenant:
        return orchestrator.get_provider_config()

    settings_obj = json.loads(tenant.settings_json or "{}")
    existing_cortex = settings_obj.get("cortex", {})
    settings_obj["cortex"] = {
        "provider": payload.provider,
        "model": payload.model.strip(),
        "token_budget": payload.token_budget,
        "base_url": payload.base_url.strip(),
        "api_key": payload.api_key if payload.api_key is not None else existing_cortex.get("api_key", ""),
    }
    tenant.settings_json = json.dumps(settings_obj)

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="cortex.config.updated",
        resource_type="tenant_settings",
        resource_id=principal.tenant_id,
        details={"provider": payload.provider, "model": payload.model, "token_budget": payload.token_budget},
    )
    db.commit()
    return orchestrator.get_provider_config(settings_obj["cortex"])


@router.get("/agents")
def list_agents(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    override = _get_tenant_cortex_override(db, principal.tenant_id)
    logs = db.scalars(
        select(AIExecutionLog)
        .where(AIExecutionLog.tenant_id == principal.tenant_id)
        .order_by(desc(AIExecutionLog.created_at))
        .limit(50)
    ).all()
    return {
        "provider_config": orchestrator.get_provider_config(override),
        "agents": [
            {
                "name": a.name,
                "role": a.role,
                "allowed_tools": a.allowed_tools,
                "token_budget": a.token_budget,
                "timeout_seconds": a.timeout_seconds,
                "status": a.status,
            }
            for a in AGENT_REGISTRY
        ],
        "execution_history": [
            {
                "id": l.id,
                "agent_name": l.agent_name,
                "provider": l.provider,
                "model": l.model,
                "prompt_tokens": l.prompt_tokens,
                "completion_tokens": l.completion_tokens,
                "latency_ms": l.latency_ms,
                "status": l.status,
                "output_schema_valid": l.output_schema_valid,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ],
    }


@router.post("/analyze")
async def run_cortex_analysis(
    payload: CortexAnalyzeRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    override = _get_tenant_cortex_override(db, principal.tenant_id)
    alerts = db.scalars(
        select(SentinelAlert)
        .where(SentinelAlert.tenant_id == principal.tenant_id)
        .order_by(desc(SentinelAlert.created_at))
        .limit(20)
    ).all()
    assets = db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == principal.tenant_id)).all()

    analysis = await orchestrator.analyze_incident(
        tenant_id=principal.tenant_id,
        alerts=[
            {
                "id": a.id,
                "rule_id": a.rule_id,
                "title": a.title,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "session_id": a.session_id,
                "asset_id": a.asset_id,
            }
            for a in alerts
        ],
        assets=[{"id": x.id, "name": x.name, "asset_type": x.asset_type} for x in assets],
        agent_name=payload.agent_name,
        tenant_override=override,
    )

    ai_log = AIExecutionLog(
        tenant_id=principal.tenant_id,
        agent_name=analysis.agent_name,
        provider=analysis.provider,
        model=analysis.model,
        prompt_tokens=analysis.prompt_tokens,
        completion_tokens=analysis.completion_tokens,
        latency_ms=analysis.latency_ms,
        status="completed",
        output_schema_valid=True,
    )
    db.add(ai_log)

    created_recommendations = []
    for action in analysis.proposed_actions:
        policy_res = evaluate_policy(
            PolicyEvaluationRequest(
                tenant_id=principal.tenant_id,
                actor_role=principal.role.value,
                action_type=action.action_type,
                target_scope=json.dumps(action.scope),
                source_module="cortex",
                ai_generated=True,
                has_rollback_strategy=bool(action.rollback_strategy.strip()),
                has_expiration=action.expiration_minutes > 0,
            )
        )
        approval_status = "pending" if policy_res.status != PolicyDecisionStatus.BLOCKED else "rejected"
        rec = DefensiveRecommendation(
            tenant_id=principal.tenant_id,
            source_module="cortex",
            agent_name=analysis.agent_name,
            action_type=action.action_type,
            target_asset_id=action.scope.get("asset_id"),
            title=action.title,
            rationale=action.rationale,
            scope_json=json.dumps(action.scope),
            preconditions_json=json.dumps(action.preconditions),
            rollback_strategy=action.rollback_strategy,
            risk_level=action.risk_level,
            requires_approval=policy_res.requires_human_approval,
            policy_status=policy_res.status.value,
            policy_reasons_json=json.dumps(policy_res.reasons),
            approval_status=approval_status,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=action.expiration_minutes),
        )
        db.add(rec)
        db.flush()
        created_recommendations.append({
            "id": rec.id,
            "action_type": rec.action_type,
            "title": rec.title,
            "policy_status": rec.policy_status,
            "policy_reasons": policy_res.reasons,
            "approval_status": rec.approval_status,
        })

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="cortex.analysis.executed",
        resource_type="ai_execution",
        resource_id=ai_log.id,
        details={"provider": analysis.provider, "recommendations_created": len(created_recommendations)},
    )
    db.commit()

    return {
        "analysis": analysis.model_dump(),
        "recommendations": created_recommendations,
    }

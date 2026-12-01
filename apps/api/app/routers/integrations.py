"""Integration SDK routes: SSRF-safe webhook validation and Wazuh NDJSON export preview."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from integration_sdk import WazuhJsonConnector, WebhookConnector
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import SentinelAlert
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CreateIntegrationTestRequest

router = APIRouter(prefix="/integrations", tags=["Integrations"])


@router.get("")
def list_integrations(principal: Principal = Depends(get_current_principal)):
    return [
        {"id": "generic-webhook", "name": "Generic Webhook (SSRF-Protected)", "status": "active", "protocol": "HTTPS JSON"},
        {"id": "wazuh", "name": "Wazuh SIEM JSON Connector", "status": "active", "protocol": "NDJSON / REST"},
        {"id": "stix-taxii", "name": "STIX 2.1 / TAXII Export", "status": "planned", "protocol": "STIX 2.1"},
        {"id": "elastic-splunk", "name": "Elastic / Splunk / Sentinel Connectors", "status": "planned", "protocol": "REST"},
    ]


@router.post("/webhook/validate")
def validate_webhook(
    payload: CreateIntegrationTestRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
):
    try:
        connector = WebhookConnector(
            payload.webhook_url,
            shared_token=payload.shared_token,
            allow_private_lab=settings.allow_private_lab_webhooks,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"valid": True, "endpoint_url": connector.endpoint_url}


@router.get("/wazuh/preview")
def preview_wazuh_export(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    alerts = db.scalars(
        select(SentinelAlert)
        .where(SentinelAlert.tenant_id == principal.tenant_id)
        .order_by(desc(SentinelAlert.created_at))
        .limit(5)
    ).all()
    wazuh = WazuhJsonConnector()
    return [
        wazuh.format_wazuh_event({
            "tenant_id": a.tenant_id,
            "asset_id": a.asset_id,
            "session_id": a.session_id,
            "rule_id": a.rule_id,
            "title": a.title,
            "severity": a.severity,
            "risk_score": a.risk_score,
        })
        for a in alerts
    ]

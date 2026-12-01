"""Integration SDK routes: SSRF-safe webhook validation, Wazuh/Elastic ECS previews, and Suricata EVE JSON ingestion."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from integration_sdk import ElasticEcsConnector, WazuhJsonConnector, WebhookConnector, normalize_suricata_eve_alert
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import SentinelAlert, ThreatIndicatorRecord
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CreateIntegrationTestRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/integrations", tags=["Integrations"])


class SuricataIngestRequest(BaseModel):
    eve_records: list[dict[str, Any]]


@router.get("")
def list_integrations(principal: Principal = Depends(get_current_principal)):
    return [
        {"id": "generic-webhook", "name": "Generic Webhook (SSRF-Protected)", "status": "active", "protocol": "HTTPS JSON"},
        {"id": "wazuh", "name": "Wazuh SIEM JSON Connector", "status": "active", "protocol": "NDJSON / REST"},
        {"id": "elastic-ecs", "name": "Elastic Security ECS Exporter", "status": "active", "protocol": "ECS 8.11 JSON"},
        {"id": "suricata-eve", "name": "Suricata EVE JSON Ingestor", "status": "active", "protocol": "EVE JSON"},
        {"id": "stix-taxii", "name": "STIX 2.1 Bundle Export (HUNT)", "status": "active", "protocol": "STIX 2.1 JSON"},
        {"id": "taxii-server", "name": "TAXII 2.1 Server (/taxii2/)", "status": "active", "protocol": "TAXII 2.1"},
        {"id": "elastic", "name": "Elastic Security Live (_bulk ECS)", "status": "active", "protocol": "HTTPS / ApiKey"},
        {"id": "splunk-hec", "name": "Splunk HTTP Event Collector", "status": "active", "protocol": "HTTPS / HEC"},
        {"id": "microsoft-sentinel", "name": "Microsoft Sentinel (Logs Ingestion API)", "status": "active", "protocol": "DCE / DCR"},
        {"id": "misp", "name": "MISP Push / Pull", "status": "active", "protocol": "MISP REST"},
        {"id": "taxii-client", "name": "Remote TAXII 2.1 Collection Push / Pull", "status": "active", "protocol": "TAXII 2.1"},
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


@router.get("/elastic/preview")
def preview_elastic_ecs_export(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    alerts = db.scalars(
        select(SentinelAlert)
        .where(SentinelAlert.tenant_id == principal.tenant_id)
        .order_by(desc(SentinelAlert.created_at))
        .limit(5)
    ).all()
    elastic = ElasticEcsConnector()
    return [
        elastic.format_ecs_document({
            "tenant_id": a.tenant_id,
            "asset_id": a.asset_id,
            "session_id": a.session_id,
            "rule_id": a.rule_id,
            "title": a.title,
            "risk_score": a.risk_score,
        })
        for a in alerts
    ]


@router.post("/ingest/suricata", status_code=status.HTTP_201_CREATED)
def ingest_suricata_eve(
    payload: SuricataIngestRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR, Role.ANALYST)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    ingested = 0
    for rec in payload.eve_records[:50]:
        norm = normalize_suricata_eve_alert(rec)
        ind = ThreatIndicatorRecord(
            tenant_id=principal.tenant_id,
            indicator_type="ipv4",
            value=norm["source_ip"],
            confidence=0.8 if norm["severity"] == "high" else 0.65,
            source="suricata-eve",
            notes=f"{norm['signature']} ({norm['category']})",
        )
        db.add(ind)
        ingested += 1

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="integrations.suricata.ingested",
        resource_type="threat_indicator",
        resource_id=principal.tenant_id,
        details={"count": ingested},
    )
    db.commit()
    return {"ingested_indicators": ingested}

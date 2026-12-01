"""Standardized Integration SDK: Webhooks (SSRF-safe), Wazuh JSON, Elastic ECS, and Suricata EVE ingest."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx
from policy_engine import validate_outbound_webhook_url


@dataclass
class IntegrationResult:
    ok: bool
    connector: str
    detail: str
    status_code: int | None = None


class BaseConnector(ABC):
    name: str

    @abstractmethod
    async def dispatch_alert(self, payload: dict[str, Any]) -> IntegrationResult:
        """Send an authorized alert/event payload to an external system."""


class WebhookConnector(BaseConnector):
    name = "generic_webhook"

    def __init__(self, endpoint_url: str, shared_token: str | None = None, allow_private_lab: bool = False):
        allowed, reason = validate_outbound_webhook_url(endpoint_url, allow_private_lab=allow_private_lab)
        if not allowed:
            raise ValueError(f"Webhook URL rejected by SSRF policy: {reason}")
        self.endpoint_url = endpoint_url
        self.shared_token = shared_token

    async def dispatch_alert(self, payload: dict[str, Any]) -> IntegrationResult:
        headers = {"Content-Type": "application/json", "User-Agent": "DECOYNTRA-IntegrationSDK/1.0"}
        if self.shared_token:
            headers["X-Decoyntra-Signature"] = self.shared_token
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.post(self.endpoint_url, json=payload, headers=headers)
            return IntegrationResult(
                ok=200 <= resp.status_code < 300,
                connector=self.name,
                detail=f"HTTP {resp.status_code}",
                status_code=resp.status_code,
            )


class WazuhJsonConnector(BaseConnector):
    """Documented Wazuh JSON-ingestion connector format."""

    name = "wazuh"

    def format_wazuh_event(self, alert: dict[str, Any]) -> dict[str, Any]:
        return {
            "integration": "decoyntra",
            "rule": {
                "id": alert.get("rule_id", "DCTR-000"),
                "description": alert.get("title", "DECOYNTRA Sentinel Alert"),
                "level": 12 if alert.get("severity") == "critical" else 8,
                "mitre": {"id": alert.get("mitre_mappings", [])},
            },
            "data": {
                "tenant_id": alert.get("tenant_id"),
                "asset_id": alert.get("asset_id"),
                "session_id": alert.get("session_id"),
                "risk_score": alert.get("risk_score"),
            },
        }

    async def dispatch_alert(self, payload: dict[str, Any]) -> IntegrationResult:
        formatted = self.format_wazuh_event(payload)
        return IntegrationResult(ok=True, connector=self.name, detail=f"Formatted Wazuh NDJSON payload ({len(formatted)} keys)")


class ElasticEcsConnector(BaseConnector):
    """Elastic Common Schema (ECS) alert formatter."""

    name = "elastic_ecs"

    def format_ecs_document(self, alert: dict[str, Any]) -> dict[str, Any]:
        return {
            "ecs": {"version": "8.11"},
            "event": {
                "kind": "alert",
                "category": ["intrusion_detection"],
                "severity": alert.get("risk_score", 50),
                "module": "decoyntra.sentinel",
            },
            "rule": {"id": alert.get("rule_id"), "name": alert.get("title")},
            "decoyntra": {
                "tenant_id": alert.get("tenant_id"),
                "asset_id": alert.get("asset_id"),
                "session_id": alert.get("session_id"),
            },
        }

    async def dispatch_alert(self, payload: dict[str, Any]) -> IntegrationResult:
        doc = self.format_ecs_document(payload)
        return IntegrationResult(ok=True, connector=self.name, detail=f"Formatted ECS document ({len(doc)} top keys)")


def normalize_suricata_eve_alert(eve_record: dict[str, Any]) -> dict[str, Any]:
    """Normalize an authorized Suricata EVE JSON alert into DECOYNTRA indicator/telemetry context."""
    alert_obj = eve_record.get("alert", {})
    return {
        "source_ip": str(eve_record.get("src_ip", "0.0.0.0")),
        "dest_ip": str(eve_record.get("dest_ip", "0.0.0.0")),
        "signature": str(alert_obj.get("signature", "Suricata Network Event")),
        "severity": "high" if int(alert_obj.get("severity", 3)) <= 2 else "medium",
        "category": str(alert_obj.get("category", "network_recon")),
    }

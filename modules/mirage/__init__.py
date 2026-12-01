"""Module 01 — MIRAGE: Adaptive Cyber Deception Engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from deception_sdk import BUILTIN_TEMPLATES, DeceptionTemplate


@dataclass(frozen=True)
class AdaptiveRecommendation:
    action_type: str
    title: str
    rationale: str
    target_template_id: str
    confidence: float


class MirageService:
    """Deterministic template registry, campaign scoring, and adaptive deception recommendations."""

    def list_templates(self) -> list[dict[str, Any]]:
        return [
            {
                "template_id": t.template_id,
                "name": t.name,
                "category": t.category,
                "version": t.version,
                "description": t.description,
                "default_endpoint_prefix": t.default_endpoint_prefix,
                "tags": t.tags,
                "mitre_lures": t.mitre_lures,
                "routes": list(t.routes.keys()),
                "network_policy": t.network_policy,
                "security_profile": {
                    "non_root_uid": t.security_profile.non_root_uid,
                    "read_only_root_filesystem": t.security_profile.read_only_root_filesystem,
                    "drop_all_capabilities": t.security_profile.drop_all_capabilities,
                    "outbound_egress_policy": t.security_profile.outbound_egress_policy,
                },
            }
            for t in BUILTIN_TEMPLATES.values()
        ]

    def get_template(self, template_id: str) -> DeceptionTemplate | None:
        return BUILTIN_TEMPLATES.get(template_id)

    def calculate_campaign_effectiveness(self, total_interactions: int, unique_sessions: int, high_severity_alerts: int) -> float:
        """Compute bounded 0-100 effectiveness indicator from verified signals."""
        if total_interactions == 0:
            return 0.0
        signal_ratio = min(1.0, (unique_sessions * 0.4 + high_severity_alerts * 1.5) / max(1, total_interactions))
        volume_factor = min(1.0, total_interactions / 10.0)
        return round((signal_ratio * 0.65 + volume_factor * 0.35) * 100.0, 1)

    def recommend_adaptations(self, assets: list[dict[str, Any]], interaction_counts: dict[str, int]) -> list[AdaptiveRecommendation]:
        """Deterministic closed-loop recommendation based on measured asset signal yield."""
        recommendations: list[AdaptiveRecommendation] = []
        deployed_templates = {a.get("template_id") for a in assets if a.get("lifecycle_status") == "deployed"}

        for asset in assets:
            aid = str(asset["id"])
            count = interaction_counts.get(aid, 0)
            if asset.get("lifecycle_status") == "deployed" and count >= 5:
                recommendations.append(
                    AdaptiveRecommendation(
                        action_type="rotate_deception_asset",
                        title=f"Rotate high-interaction decoy '{asset['name']}'",
                        rationale=f"Asset received {count} interactions; rotating synthetic fingerprint preserves deception credibility.",
                        target_template_id=asset["template_id"],
                        confidence=0.84,
                    )
                )

        if "tpl-mcp-agent-lure" not in deployed_templates:
            recommendations.append(
                AdaptiveRecommendation(
                    action_type="deploy_deception_asset",
                    title="Deploy Isolated MCP Endpoint Lure",
                    rationale="No synthetic MCP endpoint is currently active to detect autonomous tool enumeration.",
                    target_template_id="tpl-mcp-agent-lure",
                    confidence=0.76,
                )
            )
        return recommendations

"""Module 04 — TWIN: Cyber Digital Twin (Graph Environment Model & Simulation Fixtures)."""

from __future__ import annotations

from typing import Any

DEFAULT_ZONES = ("dmz", "internal-app", "identity-core", "data-tier", "deception-net")


class TwinEngine:
    """Maintains an authorized logical twin of zones, services, identities, controls, and synthetic decoys."""

    def build_baseline_fixtures(self, tenant_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Generate deterministic synthetic environment nodes/edges for initial digital twin modeling."""
        nodes = [
            {
                "node_key": "zone-edge-gw",
                "label": "API Edge Gateway",
                "node_type": "application",
                "zone": "dmz",
                "criticality": "high",
                "is_synthetic": False,
                "controls": ["WAF", "TLS-1.3"],
            },
            {
                "node_key": "app-core-erp",
                "label": "Core Operations API",
                "node_type": "api",
                "zone": "internal-app",
                "criticality": "critical",
                "is_synthetic": False,
                "controls": ["mTLS", "RBAC"],
            },
            {
                "node_key": "id-sso-idp",
                "label": "Enterprise Identity Provider",
                "node_type": "identity",
                "zone": "identity-core",
                "criticality": "critical",
                "is_synthetic": False,
                "controls": ["MFA", "Short-Lived JWT"],
            },
            {
                "node_key": "data-ledger-pg",
                "label": "Primary Tenant Store",
                "node_type": "cloud_resource",
                "zone": "data-tier",
                "criticality": "critical",
                "is_synthetic": False,
                "controls": ["PostgreSQL RLS", "Encryption-at-Rest"],
            },
        ]
        edges = [
            {"source_key": "zone-edge-gw", "target_key": "app-core-erp", "relation": "routes_to", "observed": True},
            {"source_key": "app-core-erp", "target_key": "id-sso-idp", "relation": "authenticates_via", "observed": True},
            {"source_key": "app-core-erp", "target_key": "data-ledger-pg", "relation": "persists_to", "observed": True},
        ]
        return nodes, edges

    def evaluate_zone_coverage(self, nodes: list[dict[str, Any]], deception_assets: list[dict[str, Any]]) -> dict[str, Any]:
        zones_present = sorted({n.get("zone", "unknown") for n in nodes})
        deployed_decoys = [a for a in deception_assets if a.get("lifecycle_status") == "deployed"]
        critical_assets = [n for n in nodes if n.get("criticality") == "critical" and not n.get("is_synthetic")]
        coverage_pct = round(min(100.0, (len(deployed_decoys) / max(1, len(critical_assets))) * 100.0), 1)
        return {
            "zones": zones_present,
            "total_nodes": len(nodes) + len(deployed_decoys),
            "critical_production_nodes": len(critical_assets),
            "active_deception_nodes": len(deployed_decoys),
            "deception_coverage_pct": coverage_pct,
        }


MODULE_STATUS = {
    "module": "TWIN",
    "code": "04",
    "status": "active",
    "summary": "Logical Cyber Digital Twin modeling zones, controls, dependencies & synthetic lab fixtures.",
}

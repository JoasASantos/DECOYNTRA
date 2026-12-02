"""Module 07 — ATLAS: Attack Path & Risk Graph Intelligence."""

from __future__ import annotations

from typing import Any


class AtlasEngine:
    """Models observed vs. hypothetical attack paths, choke points, and before/after control simulations."""

    def build_attack_graph(
        self,
        twin_nodes: list[dict[str, Any]],
        twin_edges: list[dict[str, Any]],
        deception_assets: list[dict[str, Any]],
        alerts: list[dict[str, Any]],
        exposures: list[dict[str, Any]],
        simulate_controls: bool = False,
    ) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        for idx, n in enumerate(twin_nodes):
            nodes.append({
                "id": n["node_key"],
                "label": n["label"],
                "kind": n["node_type"],
                "zone": n["zone"],
                "criticality": n.get("criticality", "medium"),
                "observed": True,
                "x": 60 + (idx % 2) * 260,
                "y": 40 + (idx // 2) * 140,
            })

        for idx, a in enumerate(deception_assets[:6]):
            node_id = f"decoy-{a['id']}"
            nodes.append({
                "id": node_id,
                "label": f"Decoy: {a['name']} ({a['lifecycle_status']})",
                "kind": "deception_asset",
                "zone": "deception-net",
                "criticality": "deception",
                "observed": True,
                "x": 580,
                "y": 40 + idx * 105,
            })

        for e in twin_edges:
            edges.append({
                "id": f"twin-{e['source_key']}-{e['target_key']}",
                "source": e["source_key"],
                "target": e["target_key"],
                "label": e["relation"],
                "observed": True,
                "hypothetical": False,
            })

        # Observed telemetry attack edges
        for idx, al in enumerate(alerts[:5]):
            sess_id = f"session-{al['session_id']}"
            if not any(x["id"] == sess_id for x in nodes):
                nodes.append({
                    "id": sess_id,
                    "label": f"Adversary Session {al['session_id']} (Risk {al['risk_score']})",
                    "kind": "incident_session",
                    "zone": "external",
                    "criticality": al["severity"],
                    "observed": True,
                    "x": 880,
                    "y": 40 + idx * 110,
                })
            edges.append({
                "id": f"obs-alert-{al['id']}",
                "source": sess_id,
                "target": f"decoy-{al['asset_id']}",
                "label": f"Observed: {al['rule_id']}",
                "observed": True,
                "hypothetical": False,
            })

        # Hypothetical attack path modeling from open exposures -> critical nodes (distinct from observed!)
        hypothetical_paths: list[dict[str, Any]] = []
        for idx, exp in enumerate(exposures[:4]):
            exp_id = f"exp-{exp['id']}"
            nodes.append({
                "id": exp_id,
                "label": f"{exp['cve_id']} (CVSS {exp['cvss_score']})",
                "kind": "vulnerability",
                "zone": "dmz",
                "criticality": "high" if exp["cvss_score"] >= 7.0 else "medium",
                "observed": False,
                "x": 60,
                "y": 340 + idx * 95,
            })
            target_node = "app-core-erp" if any(n["node_key"] == "app-core-erp" for n in twin_nodes) else (twin_nodes[0]["node_key"] if twin_nodes else None)
            if target_node and not (simulate_controls and exp.get("containment_status") in {"mitigated", "virtual_patched"}):
                edges.append({
                    "id": f"hyp-{exp['id']}",
                    "source": exp_id,
                    "target": target_node,
                    "label": "Hypothetical Exposure Path" if not simulate_controls else "Residual Hypothetical Path",
                    "observed": False,
                    "hypothetical": True,
                })
                hypothetical_paths.append({
                    "source": exp["cve_id"],
                    "target": target_node,
                    "mitigated_in_simulation": simulate_controls and exp["priority_score"] >= 70,
                })

        choke_points = [
            {
                "node_id": "zone-edge-gw",
                "reason": "Controls all north-south ingress to internal-app; ideal virtual-patch & decoy-redirect choke point.",
                "risk_reduction_pct": 42 if simulate_controls else 0,
            },
            {
                "node_id": "id-sso-idp",
                "reason": "Central identity broker; short-lived credentials + decoy SSO trap interrupt lateral privilege escalation.",
                "risk_reduction_pct": 35 if simulate_controls else 0,
            },
        ]

        return {
            "nodes": nodes,
            "edges": edges,
            "choke_points": choke_points,
            "hypothetical_paths": hypothetical_paths,
            "simulation_active": simulate_controls,
            "legend": {
                "observed": "Verified runtime telemetry or twin dependency",
                "hypothetical": "Modeled exposure path (not observed exploitation)",
            },
        }


MODULE_STATUS = {
    "module": "ATLAS",
    "code": "07",
    "status": "active",
    "summary": "Interactive Attack Path & Risk Graph distinguishing observed telemetry from hypothetical paths.",
}

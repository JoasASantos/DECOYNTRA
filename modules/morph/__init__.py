"""Module 03 — MORPH: Moving Target Defense & Adaptive Protection Engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DriftFinding:
    asset_id: str
    asset_name: str
    drift_type: str
    severity: str
    detail: str
    recommended_action: str


@dataclass(frozen=True)
class MorphProposal:
    action_type: str
    title: str
    rationale: str
    scope: dict[str, Any]
    preconditions: list[str]
    rollback_strategy: str
    expiration_minutes: int
    risk_level: str
    impact_summary: str


class MorphEngine:
    """Policy-driven Moving Target Defense recommendation engine (never mutates infra autonomously)."""

    def analyze_drift_and_exposure(
        self,
        assets: list[dict[str, Any]],
        interaction_counts: dict[str, int],
        open_alerts_by_asset: dict[str, int],
    ) -> list[DriftFinding]:
        findings: list[DriftFinding] = []
        for asset in assets:
            aid = str(asset["id"])
            lifecycle = asset.get("lifecycle_status", "draft")
            isolation = asset.get("isolation_status", "enforced")
            hits = interaction_counts.get(aid, 0)
            alerts = open_alerts_by_asset.get(aid, 0)

            if isolation != "enforced":
                findings.append(
                    DriftFinding(
                        asset_id=aid,
                        asset_name=str(asset["name"]),
                        drift_type="isolation_policy_drift",
                        severity="high",
                        detail=f"Asset isolation_status is '{isolation}' instead of 'enforced'.",
                        recommended_action="apply_temporary_rate_limit",
                    )
                )

            if lifecycle == "deployed" and (hits >= 5 or alerts >= 2):
                findings.append(
                    DriftFinding(
                        asset_id=aid,
                        asset_name=str(asset["name"]),
                        drift_type="fingerprint_staleness",
                        severity="medium",
                        detail=f"Asset accumulated {hits} hit(s) and {alerts} alert(s); adversaries may fingerprint static responses.",
                        recommended_action="rotate_deception_asset",
                    )
                )

            if lifecycle == "deployed" and hits == 0 and int(asset.get("config_version", 1)) == 1:
                findings.append(
                    DriftFinding(
                        asset_id=aid,
                        asset_name=str(asset["name"]),
                        drift_type="low_signal_exposure",
                        severity="low",
                        detail="Deployed asset has zero interactions on initial version; consider relocating endpoint or adjusting lure tags.",
                        recommended_action="update_campaign_policy",
                    )
                )
        return findings

    def build_proposal(
        self,
        action_type: str,
        asset_id: str | None = None,
        asset_name: str = "Target Surface",
    ) -> MorphProposal:
        if action_type == "rotate_deception_asset":
            return MorphProposal(
                action_type="rotate_deception_asset",
                title=f"Controlled rotation of '{asset_name}' endpoint & fingerprint",
                rationale="Rotates synthetic route version and response headers to degrade adversary recon caching.",
                scope={"asset_id": asset_id, "rotation_mode": "version_bump"},
                preconditions=["Asset is isolated on deception_net", "Active telemetry stream is healthy"],
                rollback_strategy="Revert to prior config_version via MIRAGE rollback controller.",
                expiration_minutes=120,
                risk_level="low",
                impact_summary="Zero production impact; temporary change limited to synthetic deception route.",
            )
        if action_type == "apply_temporary_rate_limit":
            return MorphProposal(
                action_type="apply_temporary_rate_limit",
                title=f"Temporary edge rate-limit & surface narrowing on '{asset_name}'",
                rationale="Throttles automated scanners while keeping deception telemetry observable.",
                scope={"asset_id": asset_id, "max_rpm": 12},
                preconditions=["Confirm source IP is outside authorized validation harness"],
                rollback_strategy="Auto-expires at TTL or immediate operator revert.",
                expiration_minutes=60,
                risk_level="low",
                impact_summary="Limits burst requests on synthetic ingress without affecting production routes.",
            )
        return MorphProposal(
            action_type="update_campaign_policy",
            title=f"Adaptive campaign lure tuning for '{asset_name}'",
            rationale="Updates deception placement tags and short-lived decoy token rotation interval.",
            scope={"asset_id": asset_id, "token_ttl_minutes": 30},
            preconditions=["Campaign must be in active state"],
            rollback_strategy="Restore prior campaign policy version.",
            expiration_minutes=180,
            risk_level="medium",
            impact_summary="Updates decoy lure profile within isolated deception fabric.",
        )


MODULE_STATUS = {
    "module": "MORPH",
    "code": "03",
    "status": "active",
    "summary": "Policy-driven Moving Target Defense, drift analysis & controlled rotation recommendations.",
}

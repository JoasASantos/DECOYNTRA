"""Module 10 — FRICTION: Experimental Adversarial Friction Index (AFI)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

AFI_WEIGHTS: dict[str, float] = {
    "reconnaissance_resistance": 0.15,
    "exploitation_resistance": 0.20,
    "deception_effectiveness": 0.15,
    "lateral_movement_resistance": 0.20,
    "containment_speed": 0.20,
    "recovery_capability": 0.10,
}


@dataclass(frozen=True)
class AFIDimension:
    key: str
    label: str
    weight: float
    score: float | None
    status: str  # measured | unknown
    evidence: str


def compute_experimental_afi(
    deployed_assets_count: int,
    total_events: int,
    alerts_count: int,
    approved_actions_count: int,
    *,
    open_exposures_count: int = 0,
    mitigated_exposures_count: int = 0,
    twin_coverage_pct: float | None = None,
    proof_runs_count: int = 0,
    proof_pass_rate: float | None = None,
) -> dict[str, Any]:
    """Compute experimental AFI while explicitly marking unmeasured dimensions as unknown."""
    deception_score = (
        round(min(100.0, 40.0 + deployed_assets_count * 10.0 + min(30.0, total_events * 3.0)), 1)
        if deployed_assets_count > 0
        else None
    )
    recon_score = round(min(100.0, 35.0 + deployed_assets_count * 12.0), 1) if deployed_assets_count > 0 else None
    containment_score = (
        round(min(100.0, 50.0 + approved_actions_count * 15.0), 1)
        if alerts_count > 0 or approved_actions_count > 0
        else None
    )

    total_exp = open_exposures_count + mitigated_exposures_count
    exploitation_score = (
        round(max(20.0, min(100.0, (mitigated_exposures_count / total_exp) * 80.0 + 20.0)), 1)
        if total_exp > 0
        else None
    )

    lateral_score = round(min(100.0, 30.0 + (twin_coverage_pct or 0.0) * 0.7), 1) if twin_coverage_pct is not None else None

    recovery_score = (
        round(min(100.0, (proof_pass_rate or 0.0) * 100.0), 1)
        if proof_runs_count > 0 and proof_pass_rate is not None
        else None
    )

    dimensions = [
        AFIDimension(
            "reconnaissance_resistance",
            "Reconnaissance Resistance",
            0.15,
            recon_score,
            "measured" if recon_score is not None else "unknown",
            f"{deployed_assets_count} active decoy surface(s) introducing reconnaissance ambiguity."
            if recon_score is not None
            else "No active deception assets deployed.",
        ),
        AFIDimension(
            "exploitation_resistance",
            "Exploitation Resistance",
            0.20,
            exploitation_score,
            "measured" if exploitation_score is not None else "unknown",
            f"{mitigated_exposures_count}/{total_exp} tracked exposures contained via ZERO."
            if exploitation_score is not None
            else "Ingest exposures in ZERO to measure exploitation resistance.",
        ),
        AFIDimension(
            "deception_effectiveness",
            "Deception Effectiveness",
            0.15,
            deception_score,
            "measured" if deception_score is not None else "unknown",
            f"{total_events} verified deception interaction(s) captured."
            if deception_score is not None
            else "Awaiting deployed assets.",
        ),
        AFIDimension(
            "lateral_movement_resistance",
            "Lateral Movement Resistance",
            0.20,
            lateral_score,
            "measured" if lateral_score is not None else "unknown",
            f"TWIN/ATLAS critical-zone decoy coverage at {twin_coverage_pct}%."
            if lateral_score is not None
            else "Initialize TWIN topology to measure lateral resistance.",
        ),
        AFIDimension(
            "containment_speed",
            "Containment Speed",
            0.20,
            containment_score,
            "measured" if containment_score is not None else "unknown",
            f"{approved_actions_count} policy-validated defensive action(s) approved."
            if containment_score is not None
            else "No containment actions evaluated yet.",
        ),
        AFIDimension(
            "recovery_capability",
            "Recovery Capability",
            0.10,
            recovery_score,
            "measured" if recovery_score is not None else "unknown",
            f"{proof_runs_count} PROOF replay run(s) at {round((proof_pass_rate or 0) * 100)}% detection accuracy."
            if recovery_score is not None
            else "Run PROOF validation replays to measure detection & recovery readiness.",
        ),
    ]

    measured = [d for d in dimensions if d.score is not None]
    measured_weight = sum(d.weight for d in measured)
    overall_score = round(sum((d.score or 0.0) * d.weight for d in measured) / measured_weight, 1) if measured_weight > 0 else None

    return {
        "methodology_version": "0.2-experimental",
        "experimental": True,
        "overall_score": overall_score,
        "measurement_confidence": round(measured_weight, 2),
        "unknown_weight": round(1.0 - measured_weight, 2),
        "disclaimer": "Experimental index calibrated on active telemetry from MIRAGE, SENTINEL, ZERO, TWIN, and PROOF. Unmeasured categories remain explicitly marked as unknown.",
        "dimensions": [
            {
                "key": d.key,
                "label": d.label,
                "weight_pct": int(d.weight * 100),
                "score": d.score,
                "status": d.status,
                "evidence": d.evidence,
            }
            for d in dimensions
        ],
    }

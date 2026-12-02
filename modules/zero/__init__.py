"""Module 05 — ZERO: Exposure Containment Engine (CVE/CVSS/KEV Prioritization & Virtual Patching)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

BUILTIN_KEV_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2024-3094": {"cvss": 10.0, "in_kev": True, "summary": "Supply-chain backdoor pattern in SSH/compression layer"},
    "CVE-2024-21626": {"cvss": 8.6, "in_kev": True, "summary": "Container runtime fd leak / breakout risk"},
    "CVE-2023-44487": {"cvss": 7.5, "in_kev": True, "summary": "HTTP/2 Rapid Reset denial-of-service vector"},
    "CVE-2024-6387": {"cvss": 8.1, "in_kev": False, "summary": "OpenSSH regreSSHion signal handler race condition"},
    "CVE-2025-29927": {"cvss": 9.1, "in_kev": True, "summary": "Web middleware authorization bypass header vector"},
}


@dataclass(frozen=True)
class EnrichedExposure:
    cve_id: str
    asset_ref: str
    cvss_score: float
    in_cisa_kev: bool
    priority_score: int
    compensating_control: str
    virtual_patch_recommendation: str


class ZeroEngine:
    """Enriches authorized vulnerability findings and proposes policy-gated containment (never exploits targets)."""

    def enrich_vulnerability(self, cve_id: str, asset_ref: str, supplied_cvss: float | None = None) -> EnrichedExposure:
        normalized_cve = cve_id.strip().upper()
        ref = BUILTIN_KEV_CATALOG.get(normalized_cve)
        cvss = float(supplied_cvss if supplied_cvss is not None else (ref["cvss"] if ref else 6.5))
        in_kev = bool(ref["in_kev"]) if ref else False

        priority = min(100, int(cvss * 7.5) + (25 if in_kev else 0))
        if in_kev or cvss >= 9.0:
            control = "Deploy WAF virtual patch rule + tighten ingress allowlist + place synthetic canary on adjacent route."
            vpatch = f"virtual_patch_recommendation: Block anomalous header/payload pattern for {normalized_cve} at Edge Gateway."
        elif cvss >= 7.0:
            control = "Apply temporary rate limit and monitor lateral paths via SENTINEL."
            vpatch = f"virtual_patch_recommendation: Enforce strict schema validation on {asset_ref}."
        else:
            control = "Schedule standard maintenance window remediation."
            vpatch = f"Monitor {normalized_cve} during routine patch cycle."

        return EnrichedExposure(
            cve_id=normalized_cve,
            asset_ref=asset_ref,
            cvss_score=round(cvss, 1),
            in_cisa_kev=in_kev,
            priority_score=priority,
            compensating_control=control,
            virtual_patch_recommendation=vpatch,
        )


MODULE_STATUS = {
    "module": "ZERO",
    "code": "05",
    "status": "active",
    "summary": "Exposure containment, CVE/CVSS/CISA KEV prioritization & approval-gated virtual patching.",
}

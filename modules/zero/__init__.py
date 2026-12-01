"""Module 05 — ZERO: Exposure Containment Engine (Planned Interface)."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ExposureRecord:
    cve_id: str
    cvss_score: float
    in_cisa_kev: bool
    compensating_control: str


class ZeroInterface(Protocol):
    """Authorized vulnerability correlation & compensating controls interface (Phase 2)."""

    def prioritize_exposures(self, tenant_id: str) -> list[ExposureRecord]: ...


MODULE_STATUS = {
    "module": "ZERO",
    "code": "05",
    "status": "planned",
    "summary": "CVE/CVSS/CISA KEV prioritization & virtual patching workflow (Phase 2).",
}

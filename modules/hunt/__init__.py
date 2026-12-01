"""Module 06 — HUNT: Adversarial Threat Hunting (Planned Interface)."""

from typing import Any, Protocol


class HuntInterface(Protocol):
    """Threat hunting timeline & STIX 2.1 export interface (Phase 2)."""

    def export_stix_bundle(self, tenant_id: str, session_id: str) -> dict[str, Any]: ...


MODULE_STATUS = {
    "module": "HUNT",
    "code": "06",
    "status": "planned",
    "summary": "Adversarial threat hunting workspaces, ATT&CK mapping & STIX export (Phase 2).",
}

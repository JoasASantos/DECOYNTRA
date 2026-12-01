"""Module 07 — ATLAS: Attack Path & Risk Graph Intelligence (Preview Interface)."""

from typing import Any, Protocol


class AtlasInterface(Protocol):
    """Attack graph modeling clearly separating observed relationships from hypothetical paths."""

    def build_tenant_graph(self, tenant_id: str) -> dict[str, Any]: ...


MODULE_STATUS = {
    "module": "ATLAS",
    "code": "07",
    "status": "planned",
    "summary": "Interactive React Flow risk graph separating observed vs hypothetical paths (Phase 2).",
}

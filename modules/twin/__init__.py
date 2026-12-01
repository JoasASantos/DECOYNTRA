"""Module 04 — TWIN: Cyber Digital Twin (Planned Interface)."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class TwinNode:
    node_id: str
    node_type: str
    zone: str
    is_synthetic: bool


class TwinInterface(Protocol):
    """Logical environment graph & isolated defensive simulation interface (Phase 2)."""

    def get_topology(self, tenant_id: str) -> list[TwinNode]: ...


MODULE_STATUS = {
    "module": "TWIN",
    "code": "04",
    "status": "planned",
    "summary": "Logical Cyber Digital Twin with synthetic lab simulation fixtures (Phase 2).",
}

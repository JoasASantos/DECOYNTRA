"""Module 03 — MORPH: Moving Target Defense & Adaptive Protection (Planned Interface)."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class MorphRecommendationContract:
    action_id: str
    scope: str
    preconditions: list[str]
    expiration_minutes: int
    rollback_strategy: str
    approval_required: bool = True


class MorphInterface(Protocol):
    """Recommendation-only MTD engine interface (Post-MVP Phase 2)."""

    def evaluate_drift(self, tenant_id: str) -> list[MorphRecommendationContract]: ...


MODULE_STATUS = {
    "module": "MORPH",
    "code": "03",
    "status": "planned",
    "summary": "Policy-driven Moving Target Defense & controlled deception rotation (Phase 2).",
}

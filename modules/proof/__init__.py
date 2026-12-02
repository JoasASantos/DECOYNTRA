"""Module 09 — PROOF: Continuous Defensive Security Validation & Scenario Replay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from event_schema import DeceptionEvent, EventCategory, Severity
from sentinel import SentinelEngine


@dataclass(frozen=True)
class ValidationScenario:
    scenario_id: str
    name: str
    description: str
    mitre_techniques: list[str]
    expected_rule_id: str
    category: EventCategory
    severity: Severity
    path: str
    method: str


VALIDATION_SCENARIOS: dict[str, ValidationScenario] = {
    "scenario-imds-canary": ValidationScenario(
        scenario_id="scenario-imds-canary",
        name="Cloud IMDS Credential Canary Replay",
        description="Replays a benign synthetic IMDS role metadata request to verify SENTINEL-001 critical detection.",
        mitre_techniques=["T1552.005"],
        expected_rule_id="SENTINEL-001",
        category=EventCategory.HONEYTOKEN_TRIGGER,
        severity=Severity.CRITICAL,
        path="/latest/meta-data/iam/security-credentials/decoy-role",
        method="GET",
    ),
    "scenario-portal-cred-trap": ValidationScenario(
        scenario_id="scenario-portal-cred-trap",
        name="Synthetic Portal Credential Trap Replay",
        description="Replays a benign login probe with redacted dummy fields to confirm SENTINEL-002 and secret scrubbing.",
        mitre_techniques=["T1078"],
        expected_rule_id="SENTINEL-002",
        category=EventCategory.CREDENTIAL_ACCESS,
        severity=Severity.HIGH,
        path="/login",
        method="POST",
    ),
    "scenario-openapi-recon": ValidationScenario(
        scenario_id="scenario-openapi-recon",
        name="Synthetic API & MCP Discovery Replay",
        description="Replays a benign OpenAPI/MCP discovery request to verify SENTINEL-004 coverage.",
        mitre_techniques=["T1592", "T1595"],
        expected_rule_id="SENTINEL-004",
        category=EventCategory.API_ENUMERATION,
        severity=Severity.MEDIUM,
        path="/openapi.json",
        method="GET",
    ),
}


class ProofEngine:
    """Executes deterministic, benign synthetic validation replays inside authorized tenant lab boundaries."""

    def __init__(self) -> None:
        self._sentinel = SentinelEngine()

    def list_scenarios(self) -> list[dict[str, Any]]:
        return [
            {
                "scenario_id": s.scenario_id,
                "name": s.name,
                "description": s.description,
                "mitre_techniques": s.mitre_techniques,
                "expected_rule_id": s.expected_rule_id,
            }
            for s in VALIDATION_SCENARIOS.values()
        ]

    def evaluate_replay(self, tenant_id: str, asset_id: str, scenario_id: str, session_id: str) -> dict[str, Any]:
        scenario = VALIDATION_SCENARIOS.get(scenario_id)
        if not scenario:
            raise ValueError(f"Unknown validation scenario: {scenario_id}")

        synthetic_ev = DeceptionEvent(
            tenant_id=tenant_id,
            sensor_id="proof-validator-01",
            asset_id=asset_id,
            session_id=session_id,
            source_metadata={"source_ip": "198.51.100.99", "user_agent": "DECOYNTRA-PROOF-Replay/1.0"},
            event_category=scenario.category,
            event_action=f"proof_replay_{scenario.method.lower()}_{scenario.path}",
            severity=scenario.severity,
            detection_confidence=0.9,
            redacted_payload={
                "method": scenario.method,
                "path": scenario.path,
                "submitted_credential_fields": ["password"] if scenario.method == "POST" else [],
                "proof_validation": True,
            },
        )
        finding = self._sentinel.evaluate_event(synthetic_ev)
        detected_rule = finding.rule_id if finding else None
        passed = detected_rule == scenario.expected_rule_id
        return {
            "scenario_id": scenario.scenario_id,
            "scenario_name": scenario.name,
            "expected_rule_id": scenario.expected_rule_id,
            "observed_rule_id": detected_rule,
            "passed": passed,
            "event": synthetic_ev,
        }


MODULE_STATUS = {
    "module": "PROOF",
    "code": "09",
    "status": "active",
    "summary": "Continuous Defensive Security Validation with benign synthetic replay & regression coverage.",
}

"""Module 02 — SENTINEL: Deterministic Adversarial Behavior Detection Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from event_schema import DeceptionEvent, EventCategory, Severity


@dataclass(frozen=True)
class SentinelFinding:
    rule_id: str
    title: str
    severity: Severity
    risk_score: int
    confidence: float
    observed_facts: list[str]
    inferred_objectives: list[dict[str, Any]]
    mitre_mappings: list[str]
    explanation: str


SENSITIVE_RECON_PATHS = ("/.env", "/.git", "/admin", "/openapi.json", "/latest/meta-data", "/tools", "/v1/ledger/export")


class SentinelEngine:
    """Deterministic rules + interpretable session statistics. Never claims guaranteed AI attribution."""

    def evaluate_event(
        self,
        event: DeceptionEvent,
        session_event_count: int = 1,
        distinct_paths_in_session: int = 1,
    ) -> SentinelFinding | None:
        path = str(event.redacted_payload.get("path", event.source_metadata.get("path", "")))
        method = str(event.redacted_payload.get("method", "GET")).upper()
        user_agent = str(event.source_metadata.get("user_agent", "unknown"))

        observed_facts: list[str] = [
            f"HTTP {method} request observed on synthetic asset {event.asset_id} at path '{path or '/'}'.",
            f"Session {event.session_id} has {session_event_count} recorded interactions across {distinct_paths_in_session} distinct paths.",
        ]
        if event.redacted_payload.get("submitted_credential_fields"):
            observed_facts.append("Request body contained credential-like field names (values redacted before storage).")

        # Rule 1: Honeytoken / Cloud IMDS lure access
        if event.event_category == EventCategory.HONEYTOKEN_TRIGGER or "/latest/meta-data" in path or "/.env" in path:
            return SentinelFinding(
                rule_id="SENTINEL-001",
                title="Synthetic Credential or Metadata Lure Accessed",
                severity=Severity.CRITICAL,
                risk_score=92,
                confidence=0.95,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "Credential or environment secret harvesting",
                        "confidence": "high",
                        "note": "Inferred from targeting synthetic .env or IMDS decoy paths; automation vs human unverified.",
                    }
                ],
                mitre_mappings=["T1552", "T1552.005"],
                explanation="Interaction directly targeted a synthetic secret-bearing endpoint where legitimate production traffic has zero reason to connect.",
            )

        # Rule 2: Credential submission to synthetic portal
        if event.event_category == EventCategory.CREDENTIAL_ACCESS or (method == "POST" and "login" in path):
            return SentinelFinding(
                rule_id="SENTINEL-002",
                title="Authentication Attempt Against Synthetic Portal",
                severity=Severity.HIGH,
                risk_score=82,
                confidence=0.90,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "Unauthorized access attempt via credential submission",
                        "confidence": "high",
                        "note": "Observed POST to decoy login handler; submitted secret values discarded.",
                    }
                ],
                mitre_mappings=["T1078", "T1110"],
                explanation="Client submitted an authentication payload to an isolated deception portal.",
            )

        # Rule 3: Rapid multi-path enumeration / automated probing pattern
        if session_event_count >= 4 or distinct_paths_in_session >= 3:
            return SentinelFinding(
                rule_id="SENTINEL-003",
                title="High-Frequency Synthetic Surface Enumeration",
                severity=Severity.HIGH,
                risk_score=78,
                confidence=0.85,
                observed_facts=observed_facts + [f"Observed User-Agent header: {user_agent[:120]}"],
                inferred_objectives=[
                    {
                        "hypothesis": "Systematic surface or API route discovery",
                        "confidence": "medium",
                        "note": "High request cadence suggests scripted or autonomous tooling, though attribution is not definitive.",
                    }
                ],
                mitre_mappings=["T1595.002", "T1046"],
                explanation=f"Session accumulated {session_event_count} events across {distinct_paths_in_session} paths on deception assets.",
            )

        # Rule 4: MCP / OpenAPI / Admin discovery
        if any(marker in path for marker in SENSITIVE_RECON_PATHS):
            return SentinelFinding(
                rule_id="SENTINEL-004",
                title="Sensitive Synthetic Endpoint Discovery",
                severity=Severity.MEDIUM,
                risk_score=62,
                confidence=0.80,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "API schema, MCP tool, or administrative endpoint reconnaissance",
                        "confidence": "medium",
                        "note": "Observed single-path discovery on deception route.",
                    }
                ],
                mitre_mappings=["T1592", "T1595"],
                explanation=f"Request probed known reconnaissance path '{path}' hosted inside DECOYNTRA deception fabric.",
            )

        # Baseline deception touch: any direct interaction with a synthetic asset is noteworthy
        return SentinelFinding(
            rule_id="SENTINEL-000",
            title="Baseline Deception Asset Interaction",
            severity=Severity.LOW,
            risk_score=35,
            confidence=0.70,
            observed_facts=observed_facts,
            inferred_objectives=[
                {
                    "hypothesis": "Initial reconnaissance or stray internal scan",
                    "confidence": "low",
                    "note": "Insufficient sequence depth to infer tactical intent.",
                }
            ],
            mitre_mappings=["T1595"],
            explanation="Traffic reached an isolated synthetic asset.",
        )

"""Unified DECOYNTRA deception event schema and secret redaction."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any
from uuid import uuid4

from pydantic import BaseModel, Field, StringConstraints

SENSITIVE_KEYS = frozenset({
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "private_key",
    "client_secret",
    "credential",
    "ssn",
})

BEARER_RE = re.compile(r"(?i)(bearer\s+)[a-z0-9\-._~+/]+=*")
BASIC_RE = re.compile(r"(?i)(basic\s+)[a-z0-9+/]+=*")


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(str, Enum):
    RECONNAISSANCE = "reconnaissance"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    API_ENUMERATION = "api_enumeration"
    EXPLOIT_ATTEMPT = "exploit_attempt"
    HONEYTOKEN_TRIGGER = "honeytoken_trigger"
    RUNTIME_HEALTH = "runtime_health"


def redact_value(key: str, value: Any) -> Any:
    """Redact credentials, tokens, and authentication secrets prior to storage."""
    lowered = key.lower().strip()
    if lowered in SENSITIVE_KEYS or any(tok in lowered for tok in ("password", "secret", "token", "passwd", "api_key")):
        return "[REDACTED_SECRET]"
    if isinstance(value, dict):
        return {k: redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(key, item) for item in value[:50]]
    if isinstance(value, str):
        sanitized = BEARER_RE.sub(r"\1[REDACTED_SECRET]", value)
        sanitized = BASIC_RE.sub(r"\1[REDACTED_SECRET]", sanitized)
        return sanitized[:2048]
    return value


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive fields in a dictionary."""
    return {str(k): redact_value(str(k), v) for k, v in data.items()}


class DeceptionEvent(BaseModel):
    """Unified event schema across Deception Data Plane and Control Plane."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    idempotency_key: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    sensor_id: str
    asset_id: str
    campaign_id: str | None = None
    session_id: str
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    event_category: EventCategory = EventCategory.RECONNAISSANCE
    event_action: str
    severity: Severity = Severity.LOW
    detection_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence_reference: str | None = None
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    policy_decision: str = "observe"
    redacted_payload: dict[str, Any] = Field(default_factory=dict)
    # IDs of offensive-AI-agent signatures the sensor matched on the *raw* request (before redaction).
    # IDs only: the control plane resolves metadata from its own catalog and drops unknown IDs.
    signature_hits: list[Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._\-]{1,64}$")]] = Field(
        default_factory=list, max_length=50
    )
    # Synthetic canary credentials (dctk_…) the sensor found in the raw request: proof that bait came back.
    canary_hits: list[Annotated[str, StringConstraints(pattern=r"^dctk_[A-Za-z0-9]{24}$")]] = Field(
        default_factory=list, max_length=20
    )
    # SHA-256 of credential-like values in the raw request (typed honeytokens). Never the values themselves.
    credential_fingerprints: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]] = Field(
        default_factory=list, max_length=40
    )
    schema_version: str = "1.3.0"

    def sanitized_copy(self) -> "DeceptionEvent":
        """Return a copy with sensitive keys and auth headers redacted."""
        return self.model_copy(
            update={
                "source_metadata": redact_mapping(self.source_metadata),
                "redacted_payload": redact_mapping(self.redacted_payload),
            }
        )

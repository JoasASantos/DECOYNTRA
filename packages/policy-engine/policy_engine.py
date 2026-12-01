"""Deterministic security policy validator for DECOYNTRA actions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlparse


class PolicyDecisionStatus(str, Enum):
    PASSED = "passed"
    REQUIRES_APPROVAL = "requires_approval"
    BLOCKED = "blocked"


FORBIDDEN_ACTION_TYPES = frozenset({
    "execute_shell",
    "unrestricted_network_scan",
    "offensive_exploit",
    "modify_production_iam_autonomous",
    "disable_audit_logging",
    "export_real_credentials",
    "host_filesystem_mount",
    "docker_socket_access",
})

APPROVAL_REQUIRED_ACTIONS = frozenset({
    "rotate_deception_asset",
    "deploy_deception_asset",
    "retire_deception_asset",
    "apply_temporary_rate_limit",
    "update_campaign_policy",
    "quarantine_session_token",
    "virtual_patch_recommendation",
})

OBSERVATION_ONLY_ACTIONS = frozenset({
    "increase_telemetry_verbosity",
    "tag_suspicious_session",
    "enrich_threat_context",
    "emit_analyst_briefing",
})


@dataclass(frozen=True)
class PolicyEvaluationRequest:
    tenant_id: str
    actor_role: str
    action_type: str
    target_scope: str
    source_module: str
    ai_generated: bool = False
    has_rollback_strategy: bool = True
    has_expiration: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyEvaluationResult:
    status: PolicyDecisionStatus
    reasons: list[str]
    requires_human_approval: bool


def evaluate_policy(req: PolicyEvaluationRequest) -> PolicyEvaluationResult:
    """Enforce deterministic policy boundaries over all manual and AI-proposed actions."""
    reasons: list[str] = []

    if req.action_type in FORBIDDEN_ACTION_TYPES:
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.BLOCKED,
            reasons=[f"Action '{req.action_type}' is strictly prohibited by deterministic security policy."],
            requires_human_approval=False,
        )

    if not req.tenant_id or req.target_scope == "all_tenants":
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.BLOCKED,
            reasons=["Cross-tenant or unscoped actions are prohibited."],
            requires_human_approval=False,
        )

    if not req.has_rollback_strategy:
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.BLOCKED,
            reasons=["Every adaptive defensive action must define a rollback strategy."],
            requires_human_approval=False,
        )

    if req.actor_role == "viewer" and req.action_type not in OBSERVATION_ONLY_ACTIONS:
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.BLOCKED,
            reasons=["Viewer role is read-only and cannot initiate state-changing defensive actions."],
            requires_human_approval=False,
        )

    if req.ai_generated:
        reasons.append("AI-generated proposals never bypass deterministic approval gates.")

    if req.action_type in APPROVAL_REQUIRED_ACTIONS or req.ai_generated:
        if not req.has_expiration:
            reasons.append("Action lacks expiration window; elevated to human approval review.")
        reasons.append(f"Action '{req.action_type}' requires explicit operator/administrator approval.")
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.REQUIRES_APPROVAL,
            reasons=reasons,
            requires_human_approval=True,
        )

    if req.action_type in OBSERVATION_ONLY_ACTIONS:
        return PolicyEvaluationResult(
            status=PolicyDecisionStatus.PASSED,
            reasons=["Low-risk observation action permitted within tenant boundary."],
            requires_human_approval=False,
        )

    return PolicyEvaluationResult(
        status=PolicyDecisionStatus.REQUIRES_APPROVAL,
        reasons=[f"Unclassified action '{req.action_type}' defaults to human approval."],
        requires_human_approval=True,
    )


def validate_outbound_webhook_url(url: str, allow_private_lab: bool = False) -> tuple[bool, str]:
    """Prevent SSRF on outbound integration webhooks."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False, "Invalid URL syntax."

    if parsed.scheme not in {"https"} and not (allow_private_lab and parsed.scheme == "http"):
        return False, "Only HTTPS webhook endpoints are allowed."

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False, "Webhook URL must contain a valid hostname."

    if hostname in {"localhost", "metadata.google.internal"}:
        if not allow_private_lab:
            return False, f"Blocked restricted hostname: {hostname}"

    try:
        ip = ip_address(hostname)
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved) and not allow_private_lab:
            return False, f"Blocked non-public IP address target: {hostname}"
    except ValueError:
        pass

    return True, "OK"

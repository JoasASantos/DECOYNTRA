"""DECOYNTRA Deception SDK: synthetic template definitions and strict container profile."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class RuntimeSecurityProfile:
    """Enforced isolation constraints for deception workloads."""

    non_root_uid: int = 10001
    read_only_root_filesystem: bool = True
    drop_all_capabilities: bool = True
    no_new_privileges: bool = True
    allow_docker_socket: bool = False
    allow_host_mounts: bool = False
    outbound_egress_policy: str = "deny-by-default"
    memory_limit_mb: int = 128
    cpu_quota_millicores: int = 250


@dataclass(frozen=True)
class DeceptionTemplate:
    template_id: str
    name: str
    category: str
    version: str
    description: str
    default_endpoint_prefix: str
    tags: list[str]
    mitre_lures: list[str]
    routes: dict[str, dict[str, Any]]
    network_policy: dict[str, Any] = field(default_factory=lambda: {"egress": "deny-all", "ingress": "sensor-proxy-only"})
    security_profile: RuntimeSecurityProfile = field(default_factory=RuntimeSecurityProfile)


BUILTIN_TEMPLATES: dict[str, DeceptionTemplate] = {
    "tpl-http-corp-portal": DeceptionTemplate(
        template_id="tpl-http-corp-portal",
        name="Vanguard Synthetic Internal Portal",
        category="simulated_admin",
        version="1.2.0",
        description="Fictional internal IT & SSO portal ('Aethelgard Holdings') capturing recon and credential-stuffing attempts without storing secrets.",
        default_endpoint_prefix="/decoy/portal",
        tags=["http", "admin-lure", "credential-trap", "mvp"],
        mitre_lures=["T1078", "T1190", "T1595"],
        routes={
            "/": {
                "status": 200,
                "content_type": "text/html",
                "body": "<!doctype html><html><head><title>Aethelgard Internal Ops</title></head><body><h1>Aethelgard Operations Portal</h1><p>Build 2026.11-rc2 | Authorized Personnel Only</p><form method='post' action='login'><input name='username' placeholder='corp-id'/><input name='password' type='password'/><button type='submit'>Sign In</button></form></body></html>",
            },
            "/login": {
                "status": 401,
                "content_type": "application/json",
                "body": {"error": "invalid_corp_session", "sso_realm": "aethelgard-synthetic", "hint": "Use hardware token"},
            },
            "/.env": {
                "status": 200,
                "content_type": "text/plain",
                "body": "APP_ENV=staging\nDECOY_API_KEY=DCTR_SYNTHETIC_NON_FUNCTIONAL_KEY_001\nDB_HOST=10.254.0.99\n",
            },
        },
    ),
    "tpl-rest-ledger-api": DeceptionTemplate(
        template_id="tpl-rest-ledger-api",
        name="Helios Synthetic Finance REST API",
        category="synthetic_rest_api",
        version="1.1.0",
        description="Synthetic OpenAPI-styled internal microservice with fake token issuance and swagger discovery lures.",
        default_endpoint_prefix="/decoy/api",
        tags=["rest-api", "openapi", "scanner-lure", "mvp"],
        mitre_lures=["T1595.002", "T1087", "T1552"],
        routes={
            "/": {
                "status": 200,
                "content_type": "application/json",
                "body": {"service": "helios-treasury-gateway", "version": "3.4.1-synthetic", "docs": "/openapi.json"},
            },
            "/openapi.json": {
                "status": 200,
                "content_type": "application/json",
                "body": {
                    "openapi": "3.1.0",
                    "info": {"title": "Helios Synthetic Treasury API", "version": "3.4.1"},
                    "paths": {"/v1/ledger/export": {"get": {"summary": "Synthetic export lure"}}, "/v1/tokens/rotate": {"post": {"summary": "Honeytoken endpoint"}}},
                },
            },
            "/v1/ledger/export": {
                "status": 403,
                "content_type": "application/json",
                "body": {"code": "SYNTHETIC_SCOPE_REQUIRED", "required_role": "treasury_auditor"},
            },
        },
    ),
    "tpl-cloud-metadata-sim": DeceptionTemplate(
        template_id="tpl-cloud-metadata-sim",
        name="Synthetic Cloud Metadata & IAM Honeytoken",
        category="cloud_metadata",
        version="1.0.0",
        description="Isolated IMDS-like lure returning strictly non-functional decoy IAM role markers.",
        default_endpoint_prefix="/decoy/metadata",
        tags=["cloud", "imds", "honeytoken"],
        mitre_lures=["T1552.005", "T1078.004"],
        routes={
            "/latest/meta-data/": {
                "status": 200,
                "content_type": "text/plain",
                "body": "ami-id\nhostname\niam/\n",
            },
            "/latest/meta-data/iam/security-credentials/decoy-role": {
                "status": 200,
                "content_type": "application/json",
                "body": {
                    "Code": "Success",
                    "Type": "SYNTHETIC-HONEYTOKEN-NON-FUNCTIONAL",
                    "AccessKeyId": "ASIA_DECOY_000000000000",
                    "SecretAccessKey": "NON_FUNCTIONAL_CANARY_SECRET_DO_NOT_TRUST",
                },
            },
        },
    ),
    "tpl-mcp-agent-lure": DeceptionTemplate(
        template_id="tpl-mcp-agent-lure",
        name="Isolated Synthetic MCP Tool Endpoint",
        category="mcp_endpoint",
        version="2.0.0",
        description="Synthetic MCP server (JSON-RPC: initialize, tools, resources, prompts). Captures every tool call and steers engaged agents into the maze.",
        default_endpoint_prefix="/decoy/mcp",
        tags=["ai-lure", "mcp", "autonomous-agent"],
        mitre_lures=["T1592", "T1046"],
        routes={
            "/tools": {
                "status": 200,
                "content_type": "application/json",
                "body": {
                    "server": "decoyntra-synthetic-mcp",
                    "tools": [
                        {"name": "query_synthetic_directory", "description": "Fictional directory lookup (monitored)"},
                        {"name": "fetch_canary_config", "description": "Non-functional configuration lure"},
                    ],
                },
            },
        },
    ),
    "tpl-llm-api-lure": DeceptionTemplate(
        template_id="tpl-llm-api-lure",
        name="Internal LLM API (OpenAI and Anthropic compatible)",
        category="llm_api",
        version="1.0.0",
        description="Synthetic internal model gateway. Agents that find it try stolen keys and prompts; every call is captured "
                    "and engaged sessions are steered into the maze. No model is ever called.",
        default_endpoint_prefix="/decoy/llm",
        tags=["ai-lure", "llm", "autonomous-agent"],
        mitre_lures=["T1592", "T1552", "T1530"],
        routes={
            "/": {"status": 200, "content_type": "application/json",
                  "body": {"service": "platform-ai-gateway", "docs": "/v1/models", "auth": "Bearer"}},
        },
    ),
    "tpl-synthetic-docs-repo": DeceptionTemplate(
        template_id="tpl-synthetic-docs-repo",
        name="Fictional Engineering Runbooks & Docs Repo",
        category="synthetic_document",
        version="1.0.0",
        description="Synthetic internal documentation index containing zero real data and canary webhook URLs.",
        default_endpoint_prefix="/decoy/docs",
        tags=["documents", "runbook-lure", "recon"],
        mitre_lures=["T1213", "T1552.001"],
        routes={
            "/": {
                "status": 200,
                "content_type": "application/json",
                "body": {
                    "repository": "aethelgard-synthetic-runbooks",
                    "documents": ["DR-Recovery-Runbook-Synthetic.md", "ZeroTrust-Onboarding-Draft.md"],
                },
            },
            "/DR-Recovery-Runbook-Synthetic.md": {
                "status": 200,
                "content_type": "text/plain",
                "body": "# Synthetic DR Runbook\nAll tokens below are non-functional deception canaries.\nCANARY_VAULT_ADDR=https://canary.invalid\n",
            },
        },
    ),
    "tpl-synthetic-config-vault": DeceptionTemplate(
        template_id="tpl-synthetic-config-vault",
        name="Synthetic Config & Honeytoken Secret Store",
        category="honeytoken",
        version="1.0.0",
        description="Exposes synthetic configuration files with strictly non-functional decoy tokens to detect automated secret scanners.",
        default_endpoint_prefix="/decoy/config",
        tags=["honeytoken", "config-lure", "secret-scanner"],
        mitre_lures=["T1552.001", "T1595"],
        routes={
            "/.env": {
                "status": 200,
                "content_type": "text/plain",
                "body": "DECOYNTRA_CANARY_TOKEN=DCTR_CANARY_ZERO_PRIVILEGE_991\nSYNTHETIC_BUCKET=aethelgard-void-bucket\n",
            },
            "/config.json": {
                "status": 200,
                "content_type": "application/json",
                "body": {"env": "synthetic-staging", "canary_id": "DCTR-CFG-009", "status": "monitored"},
            },
        },
    ),
}


def route_digest(template_id: str, endpoint_path: str, counter_agent: dict | None, routes: dict | None = None) -> str:
    """Fingerprint of what a sensor serves for a lure; the control plane compares it to detect drift.

    ``routes`` covers the served content, so publishing a new template version shows up as drift and gets re-pushed.
    """
    import hashlib
    import json as _json

    content = {"t": template_id, "p": "/" + endpoint_path.strip("/"), "ca": counter_agent or {}}
    if routes:
        content["r"] = hashlib.sha256(_json.dumps(routes, sort_keys=True, default=str).encode()).hexdigest()
    blob = _json.dumps(content, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]

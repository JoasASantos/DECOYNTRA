"""SQLAlchemy 2.0 multi-tenant ORM models for DECOYNTRA Control Plane."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Index, Float, LargeBinary, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.sql.expression import false
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid4())


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    settings_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "email", name="uq_user_tenant_email"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RefreshToken(Base):
    """Opaque rotating refresh token (only the SHA-256 digest is stored). Not tenant-RLS: looked up pre-auth."""

    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    family_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DeceptionCampaign(Base):
    __tablename__ = "deception_campaigns"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    effectiveness_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    # Campaign manager (0019): goals, scope, period, success criteria and the frozen final report.
    goals_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]", nullable=False)
    scope_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}", nullable=False)
    success_criteria_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="", server_default="", nullable=False)
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    launched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paused_asset_ids_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]", nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    closing_note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    final_report_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class EdgeWorker(Base):
    """A Cloudflare edge Worker that diverts recognised offensive agents from a real site into one lure."""

    __tablename__ = "edge_workers"
    __table_args__ = (UniqueConstraint("tenant_id", "asset_id", name="uq_edge_worker_asset"),
                      UniqueConstraint("tenant_id", "name", name="uq_edge_worker_name"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_assets.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(63), nullable=False)  # Worker script name
    protected_site: Mapped[str] = mapped_column(String(255), default="", nullable=False)  # what the operator protects
    honeypot_origin: Mapped[str] = mapped_column(String(255), nullable=False)  # public URL of the sensor
    mode: Mapped[str] = mapped_column(String(16), default="divert", nullable=False)  # divert | observe
    options_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    key_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)  # Fernet-sealed edge key
    connector_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="generated", nullable=False)  # generated | deployed | failed
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    deployed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class DeceptionTemplateRecord(Base):
    """A tenant's custom deception template. Content lives in versions; lures pin the version they were made from."""

    __tablename__ = "deception_templates"
    __table_args__ = (UniqueConstraint("tenant_id", "template_key", name="uq_template_tenant_key"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    template_key: Mapped[str] = mapped_column(String(100), nullable=False)  # what lures reference as template_id
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="draft", nullable=False)  # draft | published | archived
    published_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    based_on: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class DeceptionTemplateVersion(Base):
    __tablename__ = "deception_template_versions"
    __table_args__ = (UniqueConstraint("template_id", "version", name="uq_template_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    template_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_templates.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(16), default="draft", nullable=False)  # draft | published | superseded
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    test_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # last test result, bound to sha256
    change_note: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


class DeceptionAsset(Base):
    __tablename__ = "deception_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    campaign_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("deception_campaigns.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False)
    template_id: Mapped[str] = mapped_column(String(100), nullable=False)
    deployment_location: Mapped[str] = mapped_column(String(120), default="isolated-deception-net", nullable=False)
    endpoint_path: Mapped[str] = mapped_column(String(255), nullable=False)
    risk_context: Mapped[str] = mapped_column(String(255), default="Internal perimeter lure", nullable=False)
    health_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    isolation_status: Mapped[str] = mapped_column(String(32), default="enforced", nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    config_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    tags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    sensor_id: Mapped[str] = mapped_column(String(100), default="runtime-edge-01", nullable=False)
    last_interaction_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class DeceptionEventRecord(Base):
    __tablename__ = "deception_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_event_tenant_idempotency"),
        Index("ix_events_tenant_asset_time", "tenant_id", "asset_id", "occurred_at"),
        Index("ix_events_tenant_session_time", "tenant_id", "session_id", "occurred_at"),
        Index("ix_events_tenant_time", "tenant_id", "occurred_at"),
        Index("ix_events_tenant_ai", "tenant_id", "ai_kind", "ai_label"),
        Index("ix_events_tenant_engaged", "tenant_id", "ca_engaged"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    sensor_id: Mapped[str] = mapped_column(String(100), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    campaign_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), default="0.0.0.0", nullable=False)
    source_metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False)
    event_action: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="low", nullable=False)
    detection_confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    mitre_tactics_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    mitre_techniques_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    policy_decision: Mapped[str] = mapped_column(String(64), default="observe", nullable=False)
    redacted_payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    signature_hits_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0.0", nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Derived at ingest from the payload so measurements and summaries aggregate in SQL instead of parsing JSON.
    derived_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    ca_engaged: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    ca_delay_ms: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    ca_maze: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    ca_followed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    ca_canaries: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    ca_worker: Mapped[str | None] = mapped_column(String(16), nullable=True)  # payload worker that answered
    ca_diverted: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    canary_reused: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    best_tier: Mapped[str | None] = mapped_column(String(4), nullable=True)
    ai_kind: Mapped[str | None] = mapped_column(String(8), nullable=True)  # llm | mcp
    ai_method: Mapped[str | None] = mapped_column(String(64), nullable=True)  # llm api or mcp method
    ai_label: Mapped[str | None] = mapped_column(String(64), nullable=True)  # llm intent or mcp tool
    ai_client: Mapped[str | None] = mapped_column(String(80), nullable=True)  # mcp client
    req_path: Mapped[str | None] = mapped_column(String(255), nullable=True)


class SentinelAlert(Base):
    __tablename__ = "sentinel_alerts"
    __table_args__ = (Index("ix_alerts_tenant_asset_time", "tenant_id", "asset_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    observed_facts_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    inferred_objectives_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    mitre_mappings_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    agent_framework: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    agent_attribution_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    analyst_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class DefensiveRecommendation(Base):
    __tablename__ = "defensive_recommendations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    source_module: Mapped[str] = mapped_column(String(32), nullable=False)
    agent_name: Mapped[str] = mapped_column(String(120), nullable=False)
    action_type: Mapped[str] = mapped_column(String(80), nullable=False)
    target_asset_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    scope_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    preconditions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    rollback_strategy: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    policy_status: Mapped[str] = mapped_column(String(32), default="requires_approval", nullable=False)
    policy_reasons_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    approval_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AIExecutionLog(Base):
    __tablename__ = "ai_execution_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(48), nullable=False)
    model: Mapped[str] = mapped_column(String(120), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    output_schema_valid: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TwinNodeRecord(Base):
    __tablename__ = "twin_nodes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    node_key: Mapped[str] = mapped_column(String(120), nullable=False)
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    node_type: Mapped[str] = mapped_column(String(64), nullable=False)
    zone: Mapped[str] = mapped_column(String(64), nullable=False)
    criticality: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    controls_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TwinEdgeRecord(Base):
    __tablename__ = "twin_edges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    source_key: Mapped[str] = mapped_column(String(120), nullable=False)
    target_key: Mapped[str] = mapped_column(String(120), nullable=False)
    relation: Mapped[str] = mapped_column(String(80), nullable=False)
    observed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExposureFindingRecord(Base):
    __tablename__ = "exposure_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    priority_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    compensating_control: Mapped[str] = mapped_column(Text, nullable=False)
    virtual_patch_recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    containment_status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    contained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatIndicatorRecord(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)
    source: Mapped[str] = mapped_column(String(80), default="analyst", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ValidationRunRecord(Base):
    __tablename__ = "validation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    scenario_id: Mapped[str] = mapped_column(String(80), nullable=False)
    scenario_name: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(36), nullable=False)
    expected_rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ResearchExperimentRecord(Base):
    __tablename__ = "research_experiments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    mode_compared: Mapped[str] = mapped_column(String(64), default="static_vs_adaptive", nullable=False)
    static_ttd_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    adaptive_ttd_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    deception_interaction_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class IntegrationConnector(Base):
    """Per-tenant live SIEM / TI connector. Secrets are Fernet-encrypted; TAXII server keys are stored as SHA-256."""

    __tablename__ = "integration_connectors"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_connector_tenant_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    connector_type: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    forward_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    min_severity: Mapped[str] = mapped_column(String(24), default="high", nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    secret_ciphertext: Mapped[str] = mapped_column(Text, default="", nullable=False)
    access_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    last_status: Mapped[str] = mapped_column(String(24), default="never", nullable=False)
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    last_dispatch_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ConnectorDelivery(Base):
    """Durable outbox row: one alert awaiting delivery to one connector. Survives restarts and SIEM outages."""

    __tablename__ = "connector_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    connector_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("integration_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(24), default="alert", nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False, index=True)  # pending|delivered|dead
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CanaryToken(Base):
    """Synthetic credential handed to an adversary (by a lure) or planted in code (by a deception PR).

    Tokens are bait, never real secrets, so storing them in clear is intended: they are matched verbatim when they
    come back to any lure.
    """

    __tablename__ = "canary_tokens"
    __table_args__ = (UniqueConstraint("tenant_id", "token", name="uq_canary_tenant_token"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    token: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    origin_kind: Mapped[str] = mapped_column(String(24), nullable=False)  # session | repository
    label: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    asset_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    placement_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    reuse_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_reuse_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_reuse_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_reuse_session: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_reuse_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Honeytoken manager (origin_kind "honeytoken"): typed bait planted by an operator.
    kind: Mapped[str] = mapped_column(String(24), default="canary", server_default="canary", nullable=False)
    fields_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}", nullable=False)
    planted_in: Mapped[str] = mapped_column(String(255), default="", server_default="", nullable=False)
    inventory_asset_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


class HoneytokenFingerprint(Base):
    """SHA-256 of each secret in a honeytoken; the sensor reports fingerprints, never values."""

    __tablename__ = "honeytoken_fingerprints"
    __table_args__ = (UniqueConstraint("tenant_id", "sha256", name="uq_honeytoken_fp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    token_id: Mapped[str] = mapped_column(String(36), ForeignKey("canary_tokens.id", ondelete="CASCADE"), nullable=False, index=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)


class CodeDeceptionPlacement(Base):
    """A decoy file proposed to a source repository through a pull request (never pushed to a default branch)."""

    __tablename__ = "code_deception_placements"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    connector_id: Mapped[str] = mapped_column(String(36), ForeignKey("integration_connectors.id", ondelete="CASCADE"), nullable=False)
    repository: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    path: Mapped[str] = mapped_column(String(300), nullable=False)
    base_branch: Mapped[str] = mapped_column(String(200), nullable=False)
    branch: Mapped[str] = mapped_column(String(200), nullable=False)
    lure_asset_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)  # pending|pr_open|merged|closed|failed
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class SessionProfile(Base):
    """Latest behavioural classification of an adversary session (recomputed on every event of the session)."""

    __tablename__ = "session_profiles"
    __table_args__ = (UniqueConstraint("tenant_id", "session_id", name="uq_profile_tenant_session"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    scores_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    features_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    sample_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    model_version: Mapped[str] = mapped_column(String(48), nullable=False)
    # Analyst ground truth: feeds the adversarial behaviour dataset / learning engine.
    analyst_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    analyst_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    analyst_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class DeceptionAdaptation(Base):
    """One applied change to a lure, kept so its effect can be measured and reverted."""

    __tablename__ = "deception_adaptations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(40), default="counter_agent", nullable=False)
    source: Mapped[str] = mapped_column(String(24), default="manual", nullable=False)  # recommendation | manual | revert | auto
    recommendation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    before_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    after_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    window_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    applied_by: Mapped[str] = mapped_column(String(36), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    reverted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reverted_by_adaptation: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Final measurements (window closed or reverted) never change, so they are stored once computed.
    measurement_json: Mapped[str | None] = mapped_column(Text, nullable=True)


class BenchmarkRun(Base):
    """One execution of the Autonomous Adversary Benchmark (reproducible from its version and seeds)."""

    __tablename__ = "benchmark_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    benchmark_version: Mapped[str] = mapped_column(String(24), nullable=False)
    behavior_model_version: Mapped[str] = mapped_column(String(48), nullable=False)
    seeds: Mapped[int] = mapped_column(Integer, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    runs_json: Mapped[str] = mapped_column(Text, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AutopilotPolicy(Base):
    """Per-tenant policy for applying deception adaptations without a human in the loop."""

    __tablename__ = "autopilot_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), default="off", nullable=False)  # off | dry_run | auto
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AutopilotDecision(Base):
    """Why the autopilot did, would have, or did not change a lure. Every decision is explainable after the fact."""

    __tablename__ = "autopilot_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("deception_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    recommendation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)  # applied | would_apply | skipped | kept | auto_reverted
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    adaptation_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class InventoryAsset(Base):
    """A real asset the deception fabric should protect. Light inventory for placement, not a CMDB."""

    __tablename__ = "inventory_assets"
    __table_args__ = (UniqueConstraint("tenant_id", "key", name="uq_inventory_tenant_key"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    key: Mapped[str] = mapped_column(String(200), nullable=False)  # normalised dedup key (hostname, repo, name)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    environment: Mapped[str] = mapped_column(String(16), default="production", nullable=False)
    zone: Mapped[str] = mapped_column(String(64), default="default", nullable=False)
    criticality: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    links_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)  # keys of assets this one reaches
    tags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    sources_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)  # [{source, ref, seen_at}]
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DatasetSnapshot(Base):
    """A versioned, anonymised export of adversary sessions (features, labels, outcomes), reproducible by hash."""

    __tablename__ = "dataset_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    rows: Mapped[int] = mapped_column(Integer, nullable=False)
    label_counts_json: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)  # JSON Lines
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ModelVersion(Base):
    """A trained behaviour model with its evaluation; at most one is active per tenant and kind."""

    __tablename__ = "model_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(24), default="behavior", nullable=False)
    version: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="candidate", nullable=False)  # candidate | active | retired
    model_json: Mapped[str] = mapped_column(Text, nullable=False)
    evaluation_json: Mapped[str] = mapped_column(Text, nullable=False)
    training_json: Mapped[str] = mapped_column(Text, nullable=False)
    recommend: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Sensor(Base):
    """A deception sensor enrolled by a tenant. It signs every event it sends and can only report for that tenant."""

    __tablename__ = "sensors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # sns_ + 24 hex, also the sensor_id in events
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)  # active | revoked
    secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)  # current and, during rotation, previous secret
    previous_valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    events_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rejected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ReportSchedule(Base):
    """A recurring report: generated on a cadence, stored, and announced through chosen connectors."""

    __tablename__ = "report_schedules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    cadence: Mapped[str] = mapped_column(String(16), nullable=False)  # weekly | monthly
    period_days: Mapped[int] = mapped_column(Integer, default=7, nullable=False)
    connector_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ReportRun(Base):
    """A generated report (PDF and its JSON data), kept for download."""

    __tablename__ = "report_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    schedule_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    period_days: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # ready | failed
    data_json: Mapped[str] = mapped_column(Text, nullable=False)
    pdf: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    delivered_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ApprovalPolicy(Base):
    """How many distinct people must approve a defensive action, by risk level."""

    __tablename__ = "approval_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    required_json: Mapped[str] = mapped_column(Text, nullable=False)  # {"low": 1, "medium": 1, "high": 2, "critical": 2}
    updated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ApprovalVote(Base):
    """One person's decision on a defensive recommendation. One vote per person per recommendation."""

    __tablename__ = "approval_votes"
    __table_args__ = (UniqueConstraint("recommendation_id", "user_id", name="uq_vote_per_user"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    recommendation_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    user_email: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)  # approved | rejected
    comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ChangeRequest(Base):
    """A sensitive platform change waiting for more people to approve it. It executes only at quorum."""

    __tablename__ = "change_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)  # autopilot_auto | model_activate | approval_policy
    target: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    summary: Mapped[str] = mapped_column(String(300), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)  # pending | executed | rejected | expired | failed
    required: Mapped[int] = mapped_column(Integer, nullable=False)
    votes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    result: Mapped[str] = mapped_column(Text, default="", nullable=False)
    requested_by: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_email: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ContainmentAction(Base):
    """Source addresses of an offensive agent pushed to enforcement (edge block list, EDR IOCs)."""

    __tablename__ = "containment_actions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_key: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    addresses_json: Mapped[str] = mapped_column(Text, nullable=False)
    results_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

"""Pydantic request and response schemas for DECOYNTRA Control Plane API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    tenant_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(min_length=2, max_length=160)


class LoginRequest(BaseModel):
    email: str
    password: str
    tenant_slug: str | None = None


class CreateTenantRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    retention_days: int = Field(default=90, ge=7, le=3650)


class CreateCampaignRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    objective: str = Field(min_length=4, max_length=1000)


class CreateAssetRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    template_id: str
    campaign_id: str | None = None
    deployment_location: str = "isolated-deception-net"
    endpoint_path: str | None = None
    risk_context: str = "Internal perimeter lure"
    tags: list[str] = Field(default_factory=list)
    counter_agent: "CounterAgentConfig | None" = None
    template_params: dict[str, str] | None = None  # custom templates only


class CounterAgentConfig(BaseModel):
    """How a lure responds once it recognises an offensive AI agent. Only ever alters synthetic responses."""

    mode: Literal["observe", "engage"] = "engage"
    trigger_tier: Literal["T1", "T2"] = "T1"
    tarpit: bool = True
    tarpit_base_ms: int = Field(default=600, ge=0, le=3000)
    tarpit_max_ms: int = Field(default=6000, ge=0, le=15000)
    maze: bool = True
    canaries: bool = True
    behavior_trigger: bool = False
    workers: bool = True
    divert: bool = True
    divert_ttl_minutes: int = Field(default=360, ge=5, le=1440)


class UpdateAlertRequest(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "false_positive"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)


class CortexAnalyzeRequest(BaseModel):
    agent_name: str = "Response Planning Agent"


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str = Field(default="", max_length=1000)


class CreateIntegrationTestRequest(BaseModel):
    webhook_url: str
    shared_token: str | None = None


CreateAssetRequest.model_rebuild()

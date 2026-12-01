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

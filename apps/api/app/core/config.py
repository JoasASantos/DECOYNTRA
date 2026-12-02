"""Application configuration for DECOYNTRA Control Plane."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    decoyntra_env: str = "development"
    app_name: str = "DECOYNTRA Control Plane"
    api_prefix: str = "/api/v1"

    database_url: str = "sqlite:///./decoyntra_local.db"
    redis_url: str | None = None

    jwt_secret_key: str = "dev-only-insecure-secret-change-in-production-32bytes"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30
    refresh_expire_days: int = 7

    sensor_shared_secret: str = "dev-sensor-shared-secret-change-me"
    # Shared sensor token (platform runtime). None: allowed except in production. Enrolled sensors always work.
    allow_shared_sensor_token: bool | None = None
    controller_token: str = "dev-controller-token-change-me"
    deployment_controller_url: str = "http://localhost:8090"

    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    rate_limit_per_minute: int = 180
    allow_private_lab_webhooks: bool = False

    # SIEM / TI connectors
    # Fernet key (urlsafe base64, 32 bytes) for connector secrets at rest. Required outside development/test.
    integration_secret_key: str | None = None
    # On-prem SIEMs usually live on private ranges; enable explicitly to allow RFC1918 connector targets.
    allow_private_integration_targets: bool = False
    integration_verify_tls: bool = True
    # "background" fans alerts out without blocking ingestion; "inline" awaits delivery (tests / debugging).
    connector_dispatch_mode: str = "background"
    # Durable outbox: retry failed deliveries with exponential backoff; 0 disables the in-process poller.
    connector_outbox_interval_seconds: float = 15.0
    # How often the API re-pushes lures a sensor is missing or serves with stale settings (0 disables).
    runtime_reconcile_interval_seconds: float = 30.0
    # CloudTrail lookups for provider-native AWS honeytokens (0 disables). LookupEvents is rate limited: keep it slow.
    aws_honeytoken_poll_seconds: float = 300.0
    report_schedule_poll_seconds: float = 300.0
    connector_max_attempts: int = 6
    connector_retry_base_seconds: float = 30.0

    # Public address of the deception runtime, used in decoy files planted in repositories.
    decoy_public_base_url: str = "http://localhost:8081"


settings = Settings()

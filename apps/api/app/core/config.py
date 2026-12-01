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
    controller_token: str = "dev-controller-token-change-me"
    deployment_controller_url: str = "http://localhost:8090"

    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    rate_limit_per_minute: int = 180
    allow_private_lab_webhooks: bool = False


settings = Settings()

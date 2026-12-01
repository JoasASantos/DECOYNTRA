"""Structured JSON logging, Prometheus metrics, and OpenTelemetry tracing hooks."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import Counter, Gauge

INGESTED_EVENTS_TOTAL = Counter(
    "decoyntra_ingested_events_total",
    "Total deception events ingested",
    ["tenant_id", "category", "severity"],
)
SENTINEL_ALERTS_TOTAL = Counter(
    "decoyntra_sentinel_alerts_total",
    "Total SENTINEL alerts emitted",
    ["tenant_id", "severity", "rule_id"],
)
ACTIVE_WS_CONNECTIONS = Gauge(
    "decoyntra_active_websocket_connections",
    "Active telemetry WebSocket connections",
)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "extra_data") and isinstance(record.extra_data, dict):
            payload.update(record.extra_data)
        return json.dumps(payload)


class SecretQueryFilter(logging.Filter):
    """Mask credentials in logged request lines (e.g. uvicorn access logs of /ws/telemetry?token=…)."""

    PATTERN = __import__("re").compile(r"((?:token|access_token|api_key)=)[^&\s\"']+", __import__("re").IGNORECASE)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            record.args = tuple(self.PATTERN.sub(r"\1[REDACTED]", a) if isinstance(a, str) else a for a in record.args)
        if isinstance(record.msg, str):
            record.msg = self.PATTERN.sub(r"\1[REDACTED]", record.msg)
        return True


def configure_observability() -> None:
    for name in ("uvicorn.access", "uvicorn.error"):
        lg = logging.getLogger(name)
        if not any(isinstance(f, SecretQueryFilter) for f in lg.filters):
            lg.addFilter(SecretQueryFilter())
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger("decoyntra")
    root.setLevel(logging.INFO)
    if not root.handlers:
        root.addHandler(handler)

    provider = TracerProvider(resource=Resource.create({"service.name": "decoyntra-control-plane"}))
    trace.set_tracer_provider(provider)

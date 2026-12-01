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


def configure_observability() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger("decoyntra")
    root.setLevel(logging.INFO)
    if not root.handlers:
        root.addHandler(handler)

    provider = TracerProvider(resource=Resource.create({"service.name": "decoyntra-control-plane"}))
    trace.set_tracer_provider(provider)

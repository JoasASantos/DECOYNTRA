"""Redis Streams event bus with backpressure (MAXLEN), DLQ, and local fallback."""

from __future__ import annotations

import logging
from typing import Any

import redis.asyncio as aioredis

from app.core.config import settings

logger = logging.getLogger("decoyntra.stream_bus")

STREAM_NAME = "decoyntra:events"
DLQ_STREAM_NAME = "decoyntra:events:dlq"
CONSUMER_GROUP = "decoyntra-sentinel-workers"
STREAM_MAXLEN = 10000


class StreamBus:
    def __init__(self, redis_url: str | None = None) -> None:
        self.redis_url = redis_url or settings.redis_url
        self._client: aioredis.Redis | None = None

    async def get_client(self) -> aioredis.Redis | None:
        if not self.redis_url:
            return None
        if self._client is None:
            self._client = aioredis.from_url(self.redis_url, decode_responses=True)
        return self._client

    async def publish_event(self, payload_json: str) -> str | None:
        client = await self.get_client()
        if client is None:
            return None
        try:
            msg_id = await client.xadd(
                STREAM_NAME,
                {"payload": payload_json},
                maxlen=STREAM_MAXLEN,
                approximate=True,
            )
            return str(msg_id)
        except Exception as exc:
            logger.warning("Redis stream publish unavailable, falling back to inline processing: %s", exc)
            return None

    async def send_to_dlq(self, payload_json: str, error_reason: str) -> None:
        client = await self.get_client()
        if client is None:
            return
        try:
            await client.xadd(
                DLQ_STREAM_NAME,
                {"payload": payload_json, "error": error_reason[:500]},
                maxlen=2000,
                approximate=True,
            )
        except Exception as exc:
            logger.error("Failed to publish to DLQ: %s", exc)

    async def publish_ws_relay(self, tenant_id: str, message_json: str) -> None:
        client = await self.get_client()
        if client is None:
            return
        try:
            await client.publish(f"decoyntra:ws:{tenant_id}", message_json)
        except Exception:
            pass


stream_bus = StreamBus()

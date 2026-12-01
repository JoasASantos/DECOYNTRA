"""DECOYNTRA Correlation Worker: consumes Redis Streams with consumer groups, retries, and DLQ."""

from __future__ import annotations

import asyncio
import logging
import os

import redis.asyncio as aioredis
from event_schema import DeceptionEvent

from app.core.observability import configure_observability
from app.db.session import SessionLocal, init_db
from app.services.event_processor import process_sanitized_event
from app.services.stream_bus import CONSUMER_GROUP, DLQ_STREAM_NAME, STREAM_NAME

logger = logging.getLogger("decoyntra.worker")


async def run_worker() -> None:
    configure_observability()
    init_db()
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    client = aioredis.from_url(redis_url, decode_responses=True)
    consumer_name = f"worker-{os.getpid()}"

    try:
        await client.xgroup_create(STREAM_NAME, CONSUMER_GROUP, id="0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            logger.warning("xgroup_create notice: %s", exc)

    logger.info("DECOYNTRA worker listening on stream %s", STREAM_NAME)
    while True:
        try:
            entries = await client.xreadgroup(
                CONSUMER_GROUP,
                consumer_name,
                {STREAM_NAME: ">"},
                count=20,
                block=2000,
            )
            if not entries:
                continue

            for _stream, messages in entries:
                for msg_id, fields in messages:
                    raw_json = fields.get("payload", "")
                    try:
                        event = DeceptionEvent.model_validate_json(raw_json)
                        with SessionLocal() as db:
                            await process_sanitized_event(db, event)
                        await client.xack(STREAM_NAME, CONSUMER_GROUP, msg_id)
                    except Exception as exc:
                        logger.error("Failed processing stream message %s: %s", msg_id, exc)
                        await client.xadd(DLQ_STREAM_NAME, {"msg_id": msg_id, "payload": raw_json, "error": str(exc)[:500]})
                        await client.xack(STREAM_NAME, CONSUMER_GROUP, msg_id)
        except Exception as exc:
            logger.warning("Worker loop error (retrying in 2s): %s", exc)
            await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(run_worker())

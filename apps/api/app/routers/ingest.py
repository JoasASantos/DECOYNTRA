"""Sensor event ingestion API: validation, redaction, Redis Stream enqueue + inline fallback."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import verify_sensor_token
from app.db.session import get_db
from app.services.event_processor import process_sanitized_event
from app.services.stream_bus import stream_bus
from event_schema import DeceptionEvent

router = APIRouter(prefix="/ingest", tags=["Ingestion Pipeline"])


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def ingest_deception_event(
    event: DeceptionEvent,
    _sensor_auth: str = Depends(verify_sensor_token),
    db: Session = Depends(get_db),
):
    """Ingest telemetry from isolated deception sensors; redact secrets immediately."""
    sanitized = event.sanitized_copy()
    stream_id = await stream_bus.publish_event(sanitized.model_dump_json())

    # Process immediately when Redis is not configured/running or for immediate synchronous visibility in MVP
    try:
        result = await process_sanitized_event(db, sanitized)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return {
        "accepted": True,
        "stream_id": stream_id,
        "processing": result,
    }

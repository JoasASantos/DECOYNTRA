"""Sensor identity: enrolment, signed ingest, tenant binding, rotation and revocation."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from event_schema import DeceptionEvent
from fastapi import HTTPException, Request, status
from sensor_auth import verify
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.secret_box import seal, unseal
from app.db.models import Sensor
from app.db.session import allow_auth_lookup, end_auth_lookup, set_tenant_rls_context

ROTATION_GRACE = timedelta(hours=24)


@dataclass
class SensorPrincipal:
    kind: str  # "sensor" (enrolled, tenant-bound) or "shared" (legacy shared secret, platform runtime)
    sensor_id: str | None = None
    tenant_id: str | None = None


def shared_token_allowed() -> bool:
    if settings.allow_shared_sensor_token is not None:
        return settings.allow_shared_sensor_token
    return settings.decoyntra_env != "production"


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def enroll(db: Session, tenant_id: str, name: str, actor_id: str) -> tuple[Sensor, str]:
    secret = secrets.token_urlsafe(32)
    s = Sensor(id="sns_" + secrets.token_hex(12), tenant_id=tenant_id, name=name, created_by=actor_id,
               secret_ciphertext=seal({"current": secret}))
    db.add(s)
    db.flush()
    return s, secret


def rotate(s: Sensor) -> str:
    old = unseal(s.secret_ciphertext)["current"]
    new = secrets.token_urlsafe(32)
    s.secret_ciphertext = seal({"current": new, "previous": old})
    s.previous_valid_until = datetime.now(timezone.utc) + ROTATION_GRACE
    s.rotated_at = datetime.now(timezone.utc)
    return new


def revoke(s: Sensor) -> None:
    s.status, s.revoked_at = "revoked", datetime.now(timezone.utc)


def _deny(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


async def authenticate(db: Session, request: Request, event: DeceptionEvent) -> SensorPrincipal:
    sensor_id = request.headers.get("x-sensor-id")
    if sensor_id:
        body = await request.body()
        allow_auth_lookup(db)
        s = db.get(Sensor, sensor_id)
        end_auth_lookup(db)
        if s is None or s.status != "active":
            raise _deny(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked sensor.")
        set_tenant_rls_context(db, s.tenant_id)
        keys = unseal(s.secret_ciphertext)
        ts, sig = request.headers.get("x-sensor-timestamp", ""), request.headers.get("x-sensor-signature", "")
        ok = verify(keys["current"], body, ts, sig)
        if not ok and keys.get("previous") and (_utc(s.previous_valid_until) or datetime.min.replace(tzinfo=timezone.utc)) > datetime.now(timezone.utc):
            ok = verify(keys["previous"], body, ts, sig)
        if not ok:
            s.rejected += 1
            db.commit()
            raise _deny(status.HTTP_401_UNAUTHORIZED, "Invalid or expired sensor signature.")
        if event.tenant_id != s.tenant_id or event.sensor_id != s.id:
            s.rejected += 1
            db.commit()
            raise _deny(status.HTTP_403_FORBIDDEN, "This sensor may only report its own events for its own tenant.")
        s.last_seen_at = datetime.now(timezone.utc)
        s.last_ip = (request.client.host if request.client else None)
        s.events_received += 1
        return SensorPrincipal("sensor", s.id, s.tenant_id)

    token = request.headers.get("x-sensor-token")
    if token:
        if not shared_token_allowed():
            raise _deny(status.HTTP_401_UNAUTHORIZED, "Shared sensor tokens are disabled; enrol the sensor and sign events.")
        if hmac.compare_digest(token, settings.sensor_shared_secret):
            return SensorPrincipal("shared")
    raise _deny(status.HTTP_401_UNAUTHORIZED, "Invalid sensor authentication.")


def serialize(s: Sensor) -> dict[str, Any]:
    return {"id": s.id, "name": s.name, "status": s.status, "created_at": _utc(s.created_at).isoformat(),
            "rotated_at": _utc(s.rotated_at).isoformat() if s.rotated_at else None,
            "previous_valid_until": _utc(s.previous_valid_until).isoformat() if s.previous_valid_until else None,
            "revoked_at": _utc(s.revoked_at).isoformat() if s.revoked_at else None,
            "last_seen_at": _utc(s.last_seen_at).isoformat() if s.last_seen_at else None, "last_ip": s.last_ip,
            "events_received": s.events_received, "rejected": s.rejected}


def env_snippet(s: Sensor, secret: str) -> str:
    return (f"SENSOR_ID={s.id}\nSENSOR_SECRET={secret}\n"
            f"CONTROL_PLANE_INGEST_URL=<https://your-control-plane>/api/v1/ingest/events")

"""Sensor enrolment and lifecycle (per-sensor identity)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import Sensor
from app.db.session import get_db, set_tenant_rls_context
from app.services import sensors as svc
from app.services.audit import record_audit_event

router = APIRouter(prefix="/sensors", tags=["Sensors"])


class Enroll(BaseModel):
    name: str = Field(min_length=2, max_length=120)


def _get(db: Session, p: Principal, sensor_id: str) -> Sensor:
    s = db.scalars(select(Sensor).where(Sensor.id == sensor_id, Sensor.tenant_id == p.tenant_id)).first()
    if s is None:
        raise HTTPException(status_code=404, detail="Sensor not found.")
    return s


def _audit(db: Session, p: Principal, action: str, s: Sensor) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=action,
                       resource_type="sensor", resource_id=s.id, details={"name": s.name})


@router.get("")
def list_sensors(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    rows = db.scalars(select(Sensor).where(Sensor.tenant_id == principal.tenant_id).order_by(desc(Sensor.created_at))).all()
    return {"items": [svc.serialize(s) for s in rows], "shared_token_allowed": svc.shared_token_allowed()}


@router.post("", status_code=status.HTTP_201_CREATED)
def enroll(payload: Enroll, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)), db: Session = Depends(get_db)):
    """Create a sensor identity. The secret is returned once and never shown again."""
    set_tenant_rls_context(db, principal.tenant_id)
    s, secret = svc.enroll(db, principal.tenant_id, payload.name.strip(), principal.user_id)
    _audit(db, principal, "sensor.enrolled", s)
    db.commit()
    return {"sensor": svc.serialize(s), "secret": secret, "env": svc.env_snippet(s, secret)}


@router.post("/{sensor_id}/rotate")
def rotate(sensor_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)), db: Session = Depends(get_db)):
    """New secret; the previous one keeps working for 24 hours so the sensor can be updated without losing events."""
    set_tenant_rls_context(db, principal.tenant_id)
    s = _get(db, principal, sensor_id)
    if s.status != "active":
        raise HTTPException(status_code=409, detail="Revoked sensors cannot be rotated; enrol a new one.")
    secret = svc.rotate(s)
    _audit(db, principal, "sensor.rotated", s)
    db.commit()
    return {"sensor": svc.serialize(s), "secret": secret, "env": svc.env_snippet(s, secret)}


@router.post("/{sensor_id}/revoke")
def revoke(sensor_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)), db: Session = Depends(get_db)):
    """Reject everything this sensor sends from now on (for example if its host was compromised)."""
    set_tenant_rls_context(db, principal.tenant_id)
    s = _get(db, principal, sensor_id)
    if s.status == "revoked":
        raise HTTPException(status_code=409, detail="Already revoked.")
    svc.revoke(s)
    _audit(db, principal, "sensor.revoked", s)
    db.commit()
    return svc.serialize(s)

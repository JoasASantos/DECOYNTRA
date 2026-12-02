"""Adversarial Learning Engine: dataset snapshots, model training, evaluation and activation."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.models import DatasetSnapshot, ModelVersion
from app.db.session import get_db, set_tenant_rls_context
from app.services import change_requests, learning
from app.services.audit import record_audit_event

router = APIRouter(prefix="/learning", tags=["Adversarial learning"])


class TrainRequest(BaseModel):
    include_synthetic: bool = True
    synthetic_seeds: int = Field(default=8, ge=1, le=30)


def _audit(db: Session, p: Principal, action: str, rid: str, details: dict) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=action,
                       resource_type="learning", resource_id=rid, details=details)


@router.get("")
def get_overview(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    return learning.overview(db, principal.tenant_id)


@router.post("/datasets", status_code=status.HTTP_201_CREATED)
def create_snapshot(principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    snap = learning.snapshot(db, principal.tenant_id, principal.user_id)
    _audit(db, principal, "learning.dataset.created", snap.id, {"version": snap.version, "rows": snap.rows, "sha256": snap.sha256})
    db.commit()
    return learning.serialize_snapshot(snap)


@router.get("/datasets/{snapshot_id}/export")
def export_snapshot(snapshot_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    snap = db.scalars(select(DatasetSnapshot).where(DatasetSnapshot.id == snapshot_id, DatasetSnapshot.tenant_id == principal.tenant_id)).first()
    if snap is None:
        raise HTTPException(status_code=404, detail="Dataset not found.")
    return Response(content=snap.content, media_type="application/x-ndjson",
                    headers={"Content-Disposition": f'attachment; filename="decoyntra-{snap.version}.jsonl"', "X-Content-SHA256": snap.sha256})


@router.post("/models", status_code=status.HTTP_201_CREATED)
def train(payload: TrainRequest, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
          db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    result = learning.train_model(db, principal.tenant_id, principal.user_id, payload.include_synthetic, payload.synthetic_seeds)
    if not result["trained"]:
        raise HTTPException(status_code=422, detail=result["reason"])
    _audit(db, principal, "learning.model.trained", result["model"]["id"],
           {"version": result["model"]["version"], "recommend": result["model"]["recommend"]})
    db.commit()
    return result["model"]


@router.get("/models/{model_id}")
def get_model(model_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    mv = db.scalars(select(ModelVersion).where(ModelVersion.id == model_id, ModelVersion.tenant_id == principal.tenant_id)).first()
    if mv is None:
        raise HTTPException(status_code=404, detail="Model not found.")
    return {**learning.serialize_model(mv, full=True), "weights": json.loads(mv.model_json)}


def _set(model_id: str, new_status: str, principal: Principal, db: Session):
    set_tenant_rls_context(db, principal.tenant_id)
    mv = db.scalars(select(ModelVersion).where(ModelVersion.id == model_id, ModelVersion.tenant_id == principal.tenant_id)).first()
    if mv is None:
        raise HTTPException(status_code=404, detail="Model not found.")
    learning.set_status(db, mv, new_status)
    _audit(db, principal, f"learning.model.{'activated' if new_status == 'active' else 'retired'}", mv.id, {"version": mv.version})
    db.commit()
    return learning.serialize_model(mv)


@router.post("/models/{model_id}/activate")
def activate(model_id: str, response: Response, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
             db: Session = Depends(get_db)):
    """Use this model for live behaviour classification (administrators only). The heuristic stays as explanation.

    With a platform quorum above 1, activation waits for other administrators (change request).
    """
    set_tenant_rls_context(db, principal.tenant_id)
    mv = db.scalars(select(ModelVersion).where(ModelVersion.id == model_id, ModelVersion.tenant_id == principal.tenant_id)).first()
    if mv is None:
        raise HTTPException(status_code=404, detail="Model not found.")
    cr = change_requests.gate(db, principal, "model_activate", mv.id, {"model_id": mv.id},
                              f"Activate {mv.version} for live classification. {mv.reason}")
    if cr is not None:
        db.commit()
        response.status_code = 202
        return {**learning.serialize_model(mv), "change_request": change_requests.serialize(cr)}
    return _set(model_id, "active", principal, db)


@router.post("/models/{model_id}/retire")
def retire(model_id: str, principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)), db: Session = Depends(get_db)):
    """Stop using this model; live classification falls back to the heuristic."""
    return _set(model_id, "retired", principal, db)

"""Deception Template Studio: custom, versioned lure templates with validation, preview, test and publish."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, require_roles
from app.db.session import get_db, set_tenant_rls_context
from app.services import template_registry as reg
from app.services.audit import record_audit_event
from template_manifest import validate

router = APIRouter(prefix="/mirage/studio", tags=["MIRAGE Template Studio"])
EDITORS = (Role.ADMINISTRATOR, Role.OPERATOR)


class CreateTemplate(BaseModel):
    from_template: str | None = Field(default=None, max_length=100)
    category: str | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=120)


class SaveDraft(BaseModel):
    manifest: dict[str, Any]
    change_note: str = Field(default="", max_length=300)


class Params(BaseModel):
    params: dict[str, str] | None = None


class PreviewRequest(BaseModel):
    manifest: dict[str, Any]
    route: str = Field(default="/", max_length=255)
    params: dict[str, str] | None = None


class ArchiveRequest(BaseModel):
    action: Literal["archive", "restore"]


def _fail(exc: reg.RegistryError) -> HTTPException:
    return HTTPException(status_code=exc.status, detail={"message": str(exc), "errors": exc.errors})


def _audit(db: Session, p: Principal, action: str, key: str, **details: Any) -> None:
    record_audit_event(db, tenant_id=p.tenant_id, actor_id=p.user_id, actor_role=p.role.value, action=f"mirage.template.{action}",
                       resource_type="deception_template", resource_id=key, details=details)


@router.get("/templates")
def list_templates(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    return reg.studio_list(db, principal.tenant_id)


@router.get("/templates/{key}")
def get_template(key: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        return reg.studio_detail(db, principal.tenant_id, key)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc


@router.post("/templates", status_code=201)
def create_template(payload: CreateTemplate, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        rec = reg.create(db, principal.tenant_id, principal.user_id, payload.from_template, payload.category, payload.name)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "created", rec.template_key, based_on=payload.from_template, name=rec.name)
    db.commit()
    return reg.studio_detail(db, principal.tenant_id, rec.template_key)


@router.put("/templates/{key}/draft")
def save_draft(key: str, payload: SaveDraft, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        draft = reg.save_draft(db, principal.tenant_id, principal.user_id, key, payload.manifest, payload.change_note)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "draft_saved", key, version=draft.version, sha256=draft.sha256)
    db.commit()
    return {**reg.studio_detail(db, principal.tenant_id, key), "validation": {k: v for k, v in validate(payload.manifest).items() if k != "normalized"}}


@router.delete("/templates/{key}/draft")
def discard_draft(key: str, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        reg.discard_draft(db, principal.tenant_id, key)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "draft_discarded", key)
    db.commit()
    return reg.studio_detail(db, principal.tenant_id, key)


@router.post("/validate")
def validate_manifest(payload: SaveDraft, principal: Principal = Depends(get_current_principal)):
    return {k: v for k, v in validate(payload.manifest).items() if k != "normalized"}


@router.post("/preview")
def preview(payload: PreviewRequest, principal: Principal = Depends(get_current_principal)):
    """Render one route exactly as the runtime would serve it. Nothing is deployed or contacted."""
    return reg.preview(payload.manifest, payload.route, payload.params)


@router.post("/templates/{key}/test")
def test_template(key: str, payload: Params, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        result = reg.run_test(db, principal.tenant_id, key, payload.params)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "tested", key, ok=result["ok"], digest=result.get("digest"))
    db.commit()
    return result


@router.post("/templates/{key}/publish")
def publish(key: str, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        v = reg.publish(db, principal.tenant_id, principal.user_id, key)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "published", key, version=v.version, sha256=v.sha256)
    db.commit()
    return reg.studio_detail(db, principal.tenant_id, key)


@router.post("/templates/{key}/versions/{version}/restore")
def restore(key: str, version: int, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        draft = reg.restore(db, principal.tenant_id, principal.user_id, key, version)
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "restored", key, from_version=version, draft_version=draft.version)
    db.commit()
    return reg.studio_detail(db, principal.tenant_id, key)


@router.post("/templates/{key}/archive")
def archive(key: str, payload: ArchiveRequest, principal: Principal = Depends(require_roles(*EDITORS)), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    try:
        reg.set_archived(db, principal.tenant_id, key, payload.action == "archive")
    except reg.RegistryError as exc:
        raise _fail(exc) from exc
    _audit(db, principal, "archived" if payload.action == "archive" else "unarchived", key)
    db.commit()
    return reg.studio_detail(db, principal.tenant_id, key)

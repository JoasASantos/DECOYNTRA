"""Multi-tenant workspace & user management routes."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Principal, Role, get_current_principal, hash_password, require_roles
from app.db.models import Tenant, User
from app.db.session import get_db, set_tenant_rls_context
from app.schemas.contracts import CreateTenantRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/tenants", tags=["Tenants"])


class CreateTenantUserRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=10, max_length=128)
    role: Role = Role.ANALYST


@router.get("/current")
def get_current_tenant(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
    tenant = db.scalars(select(Tenant).where(Tenant.id == principal.tenant_id)).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    return {
        "id": tenant.id,
        "name": tenant.name,
        "slug": tenant.slug,
        "is_demo": tenant.is_demo,
        "retention_days": tenant.retention_days,
        "created_at": tenant.created_at.isoformat(),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_tenant(
    payload: CreateTenantRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    base_slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-") or "tenant"
    slug = base_slug
    idx = 1
    while db.scalars(select(Tenant).where(Tenant.slug == slug)).first() is not None:
        idx += 1
        slug = f"{base_slug}-{idx}"

    tenant = Tenant(name=payload.name.strip(), slug=slug, retention_days=payload.retention_days)
    db.add(tenant)
    db.flush()

    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="tenant.created",
        resource_type="tenant",
        resource_id=tenant.id,
        details={"new_tenant_slug": tenant.slug},
    )
    db.commit()
    return {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "retention_days": tenant.retention_days}


@router.get("/users")
def list_tenant_users(
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR, Role.OPERATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    users = db.scalars(select(User).where(User.tenant_id == principal.tenant_id)).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_tenant_user(
    payload: CreateTenantUserRequest,
    principal: Principal = Depends(require_roles(Role.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    set_tenant_rls_context(db, principal.tenant_id)
    existing = db.scalars(
        select(User).where(User.tenant_id == principal.tenant_id, User.email == payload.email.strip().lower())
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="User already exists in this tenant.")

    user = User(
        tenant_id=principal.tenant_id,
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role.value,
    )
    db.add(user)
    db.flush()
    record_audit_event(
        db,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="tenant.user_created",
        resource_type="user",
        resource_id=user.id,
        details={"role": user.role},
    )
    db.commit()
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role}

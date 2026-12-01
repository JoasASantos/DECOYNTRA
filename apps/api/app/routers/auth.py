"""Authentication and session management routes (Argon2id + JWT + Cookie/CSRF)."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    Principal,
    Role,
    create_access_token,
    generate_csrf_token,
    get_current_principal,
    hash_password,
    verify_password,
)
from app.db.models import Tenant, User
from app.db.session import get_db
from app.schemas.contracts import LoginRequest, RegisterRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "tenant"


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, response: Response, db: Session = Depends(get_db)):
    base_slug = _slugify(payload.tenant_name)
    slug = base_slug
    counter = 1
    while db.scalars(select(Tenant).where(Tenant.slug == slug)).first() is not None:
        counter += 1
        slug = f"{base_slug}-{counter}"

    tenant = Tenant(name=payload.tenant_name.strip(), slug=slug, is_demo=False)
    db.add(tenant)
    db.flush()

    user = User(
        tenant_id=tenant.id,
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=Role.ADMINISTRATOR.value,
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        tenant_id=tenant.id,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.tenant_registered",
        resource_type="tenant",
        resource_id=tenant.id,
        details={"tenant_slug": tenant.slug},
    )
    db.commit()

    token = create_access_token(user.id, tenant.id, user.role, user.email)
    csrf_token = generate_csrf_token()
    response.set_cookie("decoyntra_access", token, httponly=True, samesite="lax", path="/")
    response.set_cookie("decoyntra_csrf", csrf_token, httponly=False, samesite="lax", path="/")

    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "tenant_id": tenant.id,
            "tenant_name": tenant.name,
            "tenant_slug": tenant.slug,
        },
    }


@router.post("/login")
def login(payload: LoginRequest, response: Response, db: Session = Depends(get_db)):
    stmt = select(User).where(User.email == payload.email.strip().lower(), User.is_active.is_(True))
    if payload.tenant_slug:
        tenant = db.scalars(select(Tenant).where(Tenant.slug == payload.tenant_slug)).first()
        if not tenant:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
        stmt = stmt.where(User.tenant_id == tenant.id)

    user = db.scalars(stmt).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    tenant = db.scalars(select(Tenant).where(Tenant.id == user.tenant_id)).first()
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Tenant not found.")

    record_audit_event(
        db,
        tenant_id=tenant.id,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()

    token = create_access_token(user.id, tenant.id, user.role, user.email)
    csrf_token = generate_csrf_token()
    response.set_cookie("decoyntra_access", token, httponly=True, samesite="lax", path="/")
    response.set_cookie("decoyntra_csrf", csrf_token, httponly=False, samesite="lax", path="/")

    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "tenant_id": tenant.id,
            "tenant_name": tenant.name,
            "tenant_slug": tenant.slug,
        },
    }


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("decoyntra_access", path="/")
    response.delete_cookie("decoyntra_csrf", path="/")
    return {"status": "logged_out"}


@router.get("/me")
def me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    user = db.scalars(select(User).where(User.id == principal.user_id, User.tenant_id == principal.tenant_id)).first()
    tenant = db.scalars(select(Tenant).where(Tenant.id == principal.tenant_id)).first()
    if not user or not tenant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Principal record not found.")
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "tenant_id": tenant.id,
        "tenant_name": tenant.name,
        "tenant_slug": tenant.slug,
        "is_demo": tenant.is_demo,
    }

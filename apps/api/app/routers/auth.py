"""Authentication and session management routes (Argon2id + JWT + Cookie/CSRF)."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status
from pydantic import BaseModel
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
from app.core.config import settings
from app.db.models import RefreshToken, Tenant, User
from app.db.session import allow_auth_lookup, end_auth_lookup, get_db, set_tenant_rls_context
from app.schemas.contracts import LoginRequest, RegisterRequest
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication"])


REFRESH_COOKIE = "decoyntra_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _issue_refresh_token(db: Session, user: User, family_id: str | None = None) -> str:
    raw = secrets.token_urlsafe(48)
    db.add(
        RefreshToken(
            user_id=user.id,
            tenant_id=user.tenant_id,
            family_id=family_id or secrets.token_hex(16),
            token_hash=_digest(raw),
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_expire_days),
        )
    )
    return raw


def _set_session_cookies(response: Response, access: str, csrf: str, refresh: str) -> None:
    secure = settings.decoyntra_env == "production"
    response.set_cookie("decoyntra_access", access, httponly=True, samesite="lax", secure=secure, path="/")
    response.set_cookie("decoyntra_csrf", csrf, httponly=False, samesite="lax", secure=secure, path="/")
    response.set_cookie(
        REFRESH_COOKIE,
        refresh,
        httponly=True,
        samesite="strict",
        secure=secure,
        path=REFRESH_COOKIE_PATH,
        max_age=settings.refresh_expire_days * 86400,
    )


def _revoke_family(db: Session, family_id: str) -> None:
    now = datetime.now(timezone.utc)
    for rt in db.scalars(select(RefreshToken).where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))):
        rt.revoked_at = now


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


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
    set_tenant_rls_context(db, tenant.id)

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
    refresh_token = _issue_refresh_token(db, user)
    db.commit()
    _set_session_cookies(response, token, csrf_token, refresh_token)

    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "refresh_token": refresh_token,
        "expires_in": settings.jwt_expire_minutes * 60,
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

    allow_auth_lookup(db)
    user = db.scalars(stmt).first()
    end_auth_lookup(db)
    if user is not None:
        set_tenant_rls_context(db, user.tenant_id)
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
    refresh_token = _issue_refresh_token(db, user)
    db.commit()
    _set_session_cookies(response, token, csrf_token, refresh_token)

    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "refresh_token": refresh_token,
        "expires_in": settings.jwt_expire_minutes * 60,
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


class RefreshRequest(BaseModel):
    refresh_token: str | None = None


@router.post("/refresh")
def refresh_session(
    response: Response,
    payload: RefreshRequest | None = None,
    cookie_token: str | None = Cookie(default=None, alias=REFRESH_COOKIE),
    db: Session = Depends(get_db),
):
    """Rotate the refresh token and mint a new access token. Reuse of a rotated token revokes the whole family."""
    raw = (payload.refresh_token if payload else None) or cookie_token
    if not raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token required.")
    allow_auth_lookup(db)
    rt = db.scalars(select(RefreshToken).where(RefreshToken.token_hash == _digest(raw))).first()
    end_auth_lookup(db)
    if rt is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")
    set_tenant_rls_context(db, rt.tenant_id)
    if rt.revoked_at is not None:
        _revoke_family(db, rt.family_id)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected; session revoked.")
    if _as_utc(rt.expires_at) <= datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")
    allow_auth_lookup(db)
    user = db.scalars(select(User).where(User.id == rt.user_id, User.is_active.is_(True))).first()
    end_auth_lookup(db)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")
    set_tenant_rls_context(db, user.tenant_id)

    rt.revoked_at = datetime.now(timezone.utc)
    new_refresh = _issue_refresh_token(db, user, family_id=rt.family_id)
    record_audit_event(
        db,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.session_refreshed",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    access = create_access_token(user.id, user.tenant_id, user.role, user.email)
    csrf = generate_csrf_token()
    _set_session_cookies(response, access, csrf, new_refresh)
    return {
        "access_token": access,
        "token_type": "bearer",
        "csrf_token": csrf,
        "refresh_token": new_refresh,
        "expires_in": settings.jwt_expire_minutes * 60,
    }


@router.post("/logout")
def logout(
    response: Response,
    cookie_token: str | None = Cookie(default=None, alias=REFRESH_COOKIE),
    db: Session = Depends(get_db),
):
    if cookie_token:
        allow_auth_lookup(db)
        rt = db.scalars(select(RefreshToken).where(RefreshToken.token_hash == _digest(cookie_token))).first()
        end_auth_lookup(db)
        if rt is not None:
            set_tenant_rls_context(db, rt.tenant_id)
        if rt:
            _revoke_family(db, rt.family_id)
            db.commit()
    response.delete_cookie("decoyntra_access", path="/")
    response.delete_cookie("decoyntra_csrf", path="/")
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_COOKIE_PATH)
    return {"status": "logged_out"}


@router.get("/me")
def me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_tenant_rls_context(db, principal.tenant_id)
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

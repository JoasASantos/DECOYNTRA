"""Security primitives: Argon2id hashing, JWT, RBAC, CSRF, and in-memory rate limiting."""

from __future__ import annotations

import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Cookie, Depends, Header, HTTPException, Request, status

from app.core.config import settings

password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
)


class Role(str, Enum):
    ADMINISTRATOR = "administrator"
    OPERATOR = "operator"
    ANALYST = "analyst"
    VIEWER = "viewer"


def hash_password(plain: str) -> str:
    return password_hasher.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return password_hasher.verify(hashed, plain)
    except VerifyMismatchError:
        return False


def create_access_token(user_id: str, tenant_id: str, role: str, email: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
        "jti": secrets.token_hex(12),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(24)


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 180, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._hits[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(now)
        return True


rate_limiter = SlidingWindowRateLimiter(max_requests=settings.rate_limit_per_minute, window_seconds=60)


class Principal:
    def __init__(self, user_id: str, tenant_id: str, role: Role, email: str):
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.role = role
        self.email = email


async def get_current_principal(
    request: Request,
    authorization: str | None = Header(default=None),
    decoyntra_access: str | None = Cookie(default=None),
    decoyntra_csrf: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> Principal:
    token: str | None = None
    using_cookie = False

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    elif decoyntra_access:
        token = decoyntra_access
        using_cookie = True

    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication credentials required.")

    if using_cookie and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if not decoyntra_csrf or not x_csrf_token or not hmac.compare_digest(decoyntra_csrf, x_csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token validation failed.")

    payload = decode_access_token(token)
    return Principal(
        user_id=str(payload["sub"]),
        tenant_id=str(payload["tenant_id"]),
        role=Role(str(payload["role"])),
        email=str(payload["email"]),
    )


def require_roles(*allowed_roles: Role):
    def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role.value}' is not authorized for this action.",
            )
        return principal

    return dependency


def verify_sensor_token(x_sensor_token: str | None = Header(default=None)) -> str:
    if not x_sensor_token or not hmac.compare_digest(x_sensor_token, settings.sensor_shared_secret):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid sensor authentication token.")
    return x_sensor_token

"""Encryption at rest for connector secrets (Fernet / AES-128-CBC + HMAC-SHA256)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings

logger = logging.getLogger("decoyntra.secrets")


class SecretBoxError(Exception):
    pass


@lru_cache(maxsize=1)
def _fernet() -> Fernet:
    key = settings.integration_secret_key
    if not key:
        if settings.decoyntra_env not in {"development", "test"}:
            raise SecretBoxError("INTEGRATION_SECRET_KEY must be set outside development/test.")
        logger.warning("INTEGRATION_SECRET_KEY not set; deriving a development-only key from JWT_SECRET_KEY.")
        key = base64.urlsafe_b64encode(hashlib.sha256(("connectors:" + settings.jwt_secret_key).encode()).digest()).decode()
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except (ValueError, TypeError) as exc:
        raise SecretBoxError("INTEGRATION_SECRET_KEY is not a valid Fernet key.") from exc


def seal(secrets: dict[str, Any]) -> str:
    clean = {k: v for k, v in secrets.items() if v not in (None, "")}
    return _fernet().encrypt(json.dumps(clean).encode()).decode() if clean else ""


def unseal(ciphertext: str) -> dict[str, Any]:
    if not ciphertext:
        return {}
    try:
        return json.loads(_fernet().decrypt(ciphertext.encode()))
    except InvalidToken as exc:
        raise SecretBoxError("Connector secret could not be decrypted (key rotated?).") from exc


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

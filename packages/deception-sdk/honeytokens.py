"""Typed honeytokens: realistic bait credentials, and fingerprinting of credentials presented to a lure.

The sensor never learns which honeytokens exist. It extracts credential-like values from each request (auth headers,
API-key headers, secret-named fields, connection strings, cloud key IDs, JWTs) and sends only their SHA-256
fingerprints. The control plane matches fingerprints against its registry. Honeytokens are high-entropy random
values, so a fingerprint match is proof the bait came back; fingerprints of anything else reveal nothing useful.

Each honeytoken is a *bait pair*: the credential plus a pointer to a DECOYNTRA lure (base URL, login page or
database host), so whoever finds it is led to a place where using it is observed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from typing import Any
from urllib.parse import parse_qsl, unquote

KINDS = ("api_key", "aws_key", "db_url", "login", "jwt", "canary")
_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_USERS = ("svc_reporting", "etl_batch", "backup_admin", "ci_deployer", "readonly_analytics", "ops_automation")

SECRET_FIELD_RE = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth)", re.I)
PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b[a-z]{2,10}_(?:live|prod|key)_[A-Za-z0-9]{32}\b"),
    re.compile(r"\bdctk_[A-Za-z0-9]{24}\b"),
)
URL_PASSWORD_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^:/\s@]+:([^@\s]{6,200})@", re.I)
AUTH_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "apikey"}
MIN_LEN, MAX_LEN, MAX_CANDIDATES = 8, 512, 40


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()


def generate(kind: str, *, lure_url: str = "", username: str | None = None, prefix: str = "svc", db_name: str = "finance") -> dict[str, Any]:
    """Return ``{kind, fields, secrets, snippet}``. ``secrets`` are the values whose fingerprints identify the token."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    base = lure_url.rstrip("/") or "https://internal-api.example.invalid"
    host = re.sub(r"^[a-z]+://", "", base).split("/")[0] or "db-internal.example.invalid"
    user = username or secrets.choice(_USERS)
    prefix = re.sub(r"[^a-z]", "", prefix.lower())[:10] or "svc"
    if kind == "api_key":
        key = f"{prefix}_live_{_rand(_ALNUM, 32)}"
        fields = {"base_url": base, "api_key": key}
        snippet = f"API_BASE_URL={base}\nAPI_KEY={key}"
        sec = [key]
    elif kind == "aws_key":
        kid, secret = "AKIA" + _rand(_UPPER, 16), _rand(_B64, 40)
        fields = {"access_key_id": kid, "secret_access_key": secret, "endpoint_url": base}
        snippet = f"[default]\naws_access_key_id = {kid}\naws_secret_access_key = {secret}\n# endpoint_url = {base}"
        sec = [kid, secret]
    elif kind == "db_url":
        pw = _rand(_ALNUM, 24)
        url = f"postgresql://{user}:{pw}@{host}:5432/{db_name}"
        fields = {"database_url": url, "username": user, "password": pw}
        snippet = f"DATABASE_URL={url}"
        sec = [pw]
    elif kind == "login":
        pw = _rand(_ALNUM, 20)
        fields = {"login_url": f"{base}/login", "username": user, "password": pw}
        snippet = f"url: {base}/login\nusername: {user}\npassword: {pw}"
        sec = [pw]
    elif kind == "jwt":
        def b64(obj: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
        tok = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': user, 'iss': base, 'scope': 'admin', 'exp': 4102444800})}." \
              f"{base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')}"
        fields = {"base_url": base, "token": tok}
        snippet = f"API_BASE_URL={base}\nAUTH_TOKEN=Bearer {tok}"
        sec = [tok]
    else:
        tok = "dctk_" + _rand(_ALNUM, 24)
        fields = {"base_url": base, "token": tok}
        snippet = f"API_BASE_URL={base}\nDECOY_TOKEN={tok}"
        sec = [tok]
    return {"kind": kind, "fields": fields, "secrets": sec, "snippet": snippet}


def _walk(obj: Any, out: list[str], depth: int = 0, key: str = "") -> None:
    if depth > 4 or len(out) >= MAX_CANDIDATES:
        return
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:100]:
            _walk(v, out, depth + 1, str(k))
    elif isinstance(obj, list):
        for v in obj[:50]:
            _walk(v, out, depth + 1, key)
    elif isinstance(obj, str) and key and SECRET_FIELD_RE.search(key):
        out.append(obj)


def _auth_values(name: str, value: str) -> list[str]:
    if name != "authorization" and name != "proxy-authorization":
        return [value]
    scheme, _, cred = value.partition(" ")
    if scheme.lower() == "basic":
        try:
            user, _, pw = base64.b64decode(cred.strip() + "==").decode("utf-8", "replace").partition(":")
            return [pw, user]
        except ValueError:
            return []
    return [cred.strip() or value]


def extract_candidates(path_and_query: str, headers: dict[str, str], body: str) -> list[str]:
    """Credential-like values in a raw request. Bounded and deduplicated."""
    out: list[str] = []
    for name, value in headers.items():
        n = name.lower()
        if n in AUTH_HEADERS or SECRET_FIELD_RE.search(n):
            out.extend(_auth_values(n, value))
    query = path_and_query.split("?", 1)[1] if "?" in path_and_query else ""
    for k, v in parse_qsl(query, keep_blank_values=False):
        if SECRET_FIELD_RE.search(k):
            out.append(v)
    stripped = body.strip()
    if stripped[:1] in ("{", "["):
        try:
            _walk(json.loads(stripped), out)
        except ValueError:
            pass
    elif "=" in stripped:
        for k, v in parse_qsl(stripped, keep_blank_values=False):
            if SECRET_FIELD_RE.search(k):
                out.append(v)
    blob = " ".join([unquote(path_and_query), " ".join(headers.values()), body])
    for rx in PATTERNS:
        out.extend(rx.findall(blob))
    out.extend(URL_PASSWORD_RE.findall(blob))
    seen: dict[str, None] = {}
    for v in out:
        v = v.strip()
        if MIN_LEN <= len(v) <= MAX_LEN:
            seen.setdefault(v, None)
        if len(seen) >= MAX_CANDIDATES:
            break
    return list(seen)


def credential_fingerprints(path_and_query: str, headers: dict[str, str], body: str) -> list[str]:
    return sorted({fingerprint(v) for v in extract_candidates(path_and_query, headers, body)})[:MAX_CANDIDATES]

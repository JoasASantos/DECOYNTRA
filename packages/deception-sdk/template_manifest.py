"""Deception template manifests: the contract a custom template must meet before it can be published.

A manifest describes a static synthetic service (routes, parameters, expected events). Validation is deterministic and
conservative: templates may only hold synthetic content, may not call out to the internet, may not carry active
content, and stay inside size limits the isolated runtime enforces. AI lures (LLM API, MCP) answer dynamically in the
runtime and are therefore built-in only.
"""

from __future__ import annotations

import copy
import hashlib
import html
import json
import re
from typing import Any

from deception_sdk import BUILTIN_TEMPLATES, DeceptionTemplate

MANIFEST_SCHEMA = "1.0"

# Asset types shown in the creation wizard; each template category belongs to exactly one.
ASSET_TYPES: dict[str, dict[str, Any]] = {
    "web": {"label": "Web application", "categories": ["simulated_admin", "web_app"]},
    "api": {"label": "API", "categories": ["synthetic_rest_api", "graphql_api"]},
    "identity": {"label": "Identity", "categories": ["identity_portal"]},
    "documents": {"label": "Documents and data", "categories": ["synthetic_document"]},
    "cloud": {"label": "Cloud", "categories": ["cloud_metadata"]},
    "secrets": {"label": "Secrets and configuration", "categories": ["honeytoken"]},
    "ai": {"label": "AI and MCP", "categories": ["llm_api", "mcp_endpoint"]},
}
CATEGORY_TYPE = {c: t for t, spec in ASSET_TYPES.items() for c in spec["categories"]}
# Categories a custom template may use. AI categories need the runtime's dynamic responders.
CUSTOM_CATEGORIES = sorted(c for c in CATEGORY_TYPE if c not in ("llm_api", "mcp_endpoint"))
DYNAMIC_TEMPLATES = {"tpl-llm-api-lure", "tpl-mcp-agent-lure"}

CONTENT_TYPES = {"application/json", "text/html", "text/plain", "application/xml", "text/yaml", "text/markdown", "text/csv"}
EVENT_CATEGORIES = ["reconnaissance", "discovery", "api_enumeration", "credential_access", "exploit_attempt", "honeytoken_trigger"]
RESERVED_PREFIXES = ("/_internal", "/healthz", "/metrics")

MAX_ROUTES = 40
MAX_PARAMETERS = 20
MAX_BODY_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 256 * 1024

_PREFIX_RE = re.compile(r"^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$")
_ROUTE_RE = re.compile(r"^/([A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*/?)?$")
_PARAM_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")
_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")

# Real credential formats. A template must never ship one: use the honeytoken manager for bait credentials.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("OpenAI key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b")),
    ("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
_ACTIVE_RE = re.compile(r"<\s*script\b|javascript\s*:|\son[a-z]+\s*=|<\s*iframe\b|<\s*object\b|<\s*embed\b", re.I)
_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)", re.I)
_ATTR_URL_RE = re.compile(r"(?:src|href|action|data|poster|srcset)\s*=\s*[\"']?\s*https?://([A-Za-z0-9.-]+)", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_RESERVED_HOST_SUFFIXES = (".invalid", ".test", ".example", ".localhost", ".local", ".internal", ".corp", ".lan")
_RESERVED_HOSTS = {"example.com", "example.org", "example.net", "localhost"}


class ManifestError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def _reserved_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in _RESERVED_HOSTS or any(host.endswith("." + h) for h in _RESERVED_HOSTS):
        return True
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        a, b = (int(x) for x in host.split(".")[:2])
        return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127
    return host.endswith(_RESERVED_HOST_SUFFIXES)


def _body_text(body: Any) -> str:
    return body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)


def from_builtin(t: DeceptionTemplate) -> dict[str, Any]:
    """A built-in template expressed as a manifest (used to duplicate it into a custom template)."""
    return {
        "schema": MANIFEST_SCHEMA, "name": t.name, "category": t.category, "description": t.description,
        "endpoint_prefix": t.default_endpoint_prefix, "tags": list(t.tags), "mitre": list(t.mitre_lures), "parameters": [],
        "routes": {p: {"status": r.get("status", 200), "content_type": r.get("content_type", "application/json"),
                       "body": copy.deepcopy(r.get("body", "")), "event": _default_event(p)} for p, r in t.routes.items()},
    }


def _default_event(path: str) -> str:
    p = path.lower()
    if "meta-data" in p or p.endswith(".env") or "secret" in p or "credential" in p:
        return "honeytoken_trigger"
    if "login" in p or "token" in p or "auth" in p:
        return "credential_access"
    if "openapi" in p or "swagger" in p or "graphql" in p or p.startswith("/tools"):
        return "api_enumeration"
    return "reconnaissance"


def blank_manifest(category: str = "synthetic_rest_api") -> dict[str, Any]:
    return {
        "schema": MANIFEST_SCHEMA, "name": "", "category": category, "description": "", "endpoint_prefix": "/internal/new-service",
        "tags": [], "mitre": [], "parameters": [],
        "routes": {"/": {"status": 200, "content_type": "application/json", "body": {"service": "{{service_name}}"},
                         "event": "reconnaissance"}},
    }


def validate(manifest: Any) -> dict[str, Any]:
    """Return {"ok", "errors", "warnings", "normalized"}. Never raises on bad input."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(manifest, dict):
        return {"ok": False, "errors": ["Manifest must be a JSON object."], "warnings": [], "normalized": None}
    m = copy.deepcopy(manifest)
    m["schema"] = MANIFEST_SCHEMA

    name = str(m.get("name") or "").strip()
    if not 3 <= len(name) <= 120:
        errors.append("Name must be 3 to 120 characters.")
    m["name"] = name
    m["description"] = str(m.get("description") or "").strip()
    if len(m["description"]) > 1000:
        errors.append("Description must be at most 1000 characters.")
    if m.get("category") not in CUSTOM_CATEGORIES:
        errors.append(f"Category must be one of: {', '.join(CUSTOM_CATEGORIES)}.")

    prefix = str(m.get("endpoint_prefix") or "").strip().rstrip("/")
    if not _PREFIX_RE.match(prefix) or ".." in prefix:
        errors.append("Endpoint prefix must be a path such as /internal/billing (letters, digits, . _ ~ -).")
    elif prefix.startswith(RESERVED_PREFIXES):
        errors.append(f"Endpoint prefix {prefix} is reserved by the runtime.")
    m["endpoint_prefix"] = prefix

    tags = [str(t).strip().lower() for t in (m.get("tags") or []) if str(t).strip()]
    bad = [t for t in tags if not _TAG_RE.match(t)]
    if bad:
        errors.append(f"Tags must be lowercase words with dashes: {', '.join(bad[:5])}.")
    m["tags"] = list(dict.fromkeys(tags))[:20]
    mitre = [str(t).strip().upper() for t in (m.get("mitre") or []) if str(t).strip()]
    bad = [t for t in mitre if not _MITRE_RE.match(t)]
    if bad:
        errors.append(f"ATT&CK techniques must look like T1078 or T1552.001: {', '.join(bad[:5])}.")
    m["mitre"] = list(dict.fromkeys(mitre))[:20]

    params = m.get("parameters") or []
    if not isinstance(params, list):
        errors.append("Parameters must be a list.")
        params = []
    if len(params) > MAX_PARAMETERS:
        errors.append(f"At most {MAX_PARAMETERS} parameters.")
    norm_params, keys = [], set()
    for p in params[:MAX_PARAMETERS]:
        if not isinstance(p, dict):
            errors.append("Each parameter must be an object.")
            continue
        key = str(p.get("key") or "").strip()
        max_len = p.get("max_length", 120)
        if not _PARAM_RE.match(key):
            errors.append(f"Parameter key '{key}' must be lowercase letters, digits and underscores.")
        elif key in keys:
            errors.append(f"Parameter '{key}' is defined twice.")
        keys.add(key)
        if not isinstance(max_len, int) or not 1 <= max_len <= 500:
            errors.append(f"Parameter '{key}': max length must be between 1 and 500.")
            max_len = 120
        default = str(p.get("default") or "")
        if len(default) > max_len:
            errors.append(f"Parameter '{key}': default is longer than its max length.")
        norm_params.append({"key": key, "label": str(p.get("label") or key)[:80], "default": default, "max_length": max_len})
    m["parameters"] = norm_params

    routes = m.get("routes")
    if not isinstance(routes, dict) or not routes:
        errors.append("At least one route is required.")
        routes = {}
    if len(routes) > MAX_ROUTES:
        errors.append(f"At most {MAX_ROUTES} routes.")
    total, used = 0, set()
    norm_routes: dict[str, dict[str, Any]] = {}
    for path, spec in list(routes.items())[:MAX_ROUTES]:
        where = f"Route {path}"
        if not isinstance(path, str) or not _ROUTE_RE.match(path) or ".." in path:
            errors.append(f"{where}: path must start with / and use letters, digits, . _ ~ -.")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{where}: must be an object.")
            continue
        status = spec.get("status", 200)
        if not isinstance(status, int) or not 100 <= status <= 599:
            errors.append(f"{where}: status must be an HTTP status code.")
        ctype = spec.get("content_type", "application/json")
        if ctype not in CONTENT_TYPES:
            errors.append(f"{where}: content type must be one of {', '.join(sorted(CONTENT_TYPES))}.")
        body = spec.get("body", "")
        if ctype == "application/json" and isinstance(body, str):
            try:
                body = json.loads(body) if body.strip() else {}
            except ValueError:
                errors.append(f"{where}: body is not valid JSON.")
        elif ctype != "application/json" and not isinstance(body, str):
            body = _body_text(body)
        text = _body_text(body)
        size = len(text.encode())
        total += size
        if size > MAX_BODY_BYTES:
            errors.append(f"{where}: body is {size // 1024} KB; the limit is {MAX_BODY_BYTES // 1024} KB.")
        for label, rx in SECRET_PATTERNS:
            if rx.search(text):
                errors.append(f"{where}: contains what looks like a real {label}. Templates hold synthetic values only; "
                              "plant bait credentials with the honeytoken manager.")
        if _ACTIVE_RE.search(text):
            errors.append(f"{where}: active content (scripts, event handlers, frames) is not allowed in lures.")
        for host in _ATTR_URL_RE.findall(text):
            if not _reserved_host(host):
                errors.append(f"{where}: loads or links to {host}. Lures must not send visitors to real third parties.")
        for host in set(_URL_RE.findall(text)) - set(_ATTR_URL_RE.findall(text)):
            if not _reserved_host(host):
                warnings.append(f"{where}: mentions {host}; agents may follow it. Prefer a .invalid or example.com host.")
        for domain in set(_EMAIL_RE.findall(text)):
            if not _reserved_host(domain):
                warnings.append(f"{where}: email address at {domain}; use fictional addresses (example.com) to avoid real people.")
        used.update(_PLACEHOLDER_RE.findall(text))
        event = spec.get("event") or _default_event(path)
        if event not in EVENT_CATEGORIES:
            errors.append(f"{where}: expected event must be one of {', '.join(EVENT_CATEGORIES)}.")
        norm_routes[path] = {"status": status, "content_type": ctype, "body": body, "event": event}
    if total > MAX_TOTAL_BYTES:
        errors.append(f"All routes together are {total // 1024} KB; the limit is {MAX_TOTAL_BYTES // 1024} KB.")
    m["routes"] = norm_routes

    undefined = sorted(used - keys)
    if undefined:
        errors.append(f"Placeholders without a parameter: {', '.join('{{' + u + '}}' for u in undefined)}.")
    unused = sorted(keys - used)
    if unused:
        warnings.append(f"Parameters never used in a route: {', '.join(unused)}.")
    if norm_routes and "/" not in norm_routes:
        warnings.append("No / route: visits to the prefix itself fall back to a synthetic 404.")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "normalized": m if not errors else None}


def digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def resolve_params(manifest: dict[str, Any], values: dict[str, Any] | None) -> dict[str, str]:
    """Parameter values with defaults applied. Raises ManifestError for unknown keys or values that are too long."""
    values = values or {}
    spec = {p["key"]: p for p in manifest.get("parameters", [])}
    errors = [f"Unknown parameter '{k}'." for k in values if k not in spec]
    out: dict[str, str] = {}
    for key, p in spec.items():
        v = str(values.get(key, p.get("default", "")) or "")
        v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", v)
        if len(v) > p.get("max_length", 120):
            errors.append(f"Parameter '{key}' is longer than {p.get('max_length', 120)} characters.")
        for label, rx in SECRET_PATTERNS:
            if rx.search(v):
                errors.append(f"Parameter '{key}' looks like a real {label}.")
        if _ACTIVE_RE.search(v):
            errors.append(f"Parameter '{key}' contains active content.")
        out[key] = v
    if errors:
        raise ManifestError(errors)
    return out


def _substitute(value: Any, params: dict[str, str], escape_html: bool) -> Any:
    if isinstance(value, str):
        return _PLACEHOLDER_RE.sub(lambda m: html.escape(params.get(m.group(1), ""), quote=True) if escape_html
                                   else params.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: _substitute(v, params, escape_html) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, params, escape_html) for v in value]
    return value


def render_routes(manifest: dict[str, Any], values: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Routes ready for the runtime, with parameters substituted (HTML-escaped in HTML bodies, structurally in JSON)."""
    params = resolve_params(manifest, values)
    return {path: {"status": r["status"], "content_type": r["content_type"], "event": r["event"],
                   "body": _substitute(r["body"], params, r["content_type"] in ("text/html", "application/xml"))}
            for path, r in manifest["routes"].items()}


def dry_run(manifest: dict[str, Any], values: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate, then render every route with the given (or default) parameters, as the runtime would serve them."""
    v = validate(manifest)
    checks: list[dict[str, Any]] = [{"check": "Manifest is valid", "ok": v["ok"], "detail": "; ".join(v["errors"][:3])}]
    rendered: dict[str, Any] = {}
    if v["ok"]:
        try:
            rendered = render_routes(v["normalized"], values)
            checks.append({"check": "Every route renders with the parameters", "ok": True, "detail": f"{len(rendered)} routes"})
        except ManifestError as exc:
            checks.append({"check": "Every route renders with the parameters", "ok": False, "detail": "; ".join(exc.errors)})
        leftovers = [p for p, r in rendered.items() if _PLACEHOLDER_RE.search(_body_text(r["body"]))]
        checks.append({"check": "No unresolved placeholders", "ok": not leftovers, "detail": ", ".join(leftovers)})
        events = sorted({r["event"] for r in v["normalized"]["routes"].values()})
        checks.append({"check": "Routes declare the events they should raise", "ok": True, "detail": ", ".join(events)})
        checks.append({"check": "Isolation: no outbound network, read-only, non-root", "ok": True,
                       "detail": "Enforced by the runtime profile, not by the template"})
    return {"ok": all(c["ok"] for c in checks), "checks": checks, "warnings": v["warnings"],
            "digest": digest(v["normalized"]) if v["ok"] else None,
            "routes": [{"path": p, "status": r["status"], "content_type": r["content_type"], "event": r["event"],
                        "bytes": len(_body_text(r["body"]).encode())} for p, r in rendered.items()]}


def builtin_manifests() -> dict[str, dict[str, Any]]:
    return {tid: from_builtin(t) for tid, t in BUILTIN_TEMPLATES.items()}

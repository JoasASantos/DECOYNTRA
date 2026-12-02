"""Payload workers: tool-aware responses for offensive AI agents, and diversion into the honeypot.

Runs inside the isolated sensor. Stdlib only. Everything a worker returns is *synthetic*.

Why workers
-----------
Offensive agents verify each exploit with a specific probe: ``{{7*7}}`` must come back as ``49``, ``;id`` must print a
uid line, ``../../etc/passwd`` must return a passwd file, a time-based SQL injection must actually take N seconds.
A generic decoy answers all of them with the same page, so the agent marks the target "not vulnerable" and leaves.
A worker answers the probe the way a vulnerable system would, so the agent keeps going deeper into the fiction, and
every "loot" it takes away carries a session-unique canary (``dctk_…``) that is detected wherever it is reused.

Workers are picked first from the matched signatures (each catalog signature records the attack stage the tool was
in, e.g. ``exploit - SQL injection``), so tool-specific markers drive the choice; a payload classifier on the raw
request is the fallback for tools that are not in the catalog.

Safety
------
* No worker makes a network call. SSRF, OAST and JNDI probes are answered locally; nothing is ever fetched.
* Reflected values are limited to short, inert markers (no ``<``, ``>``, quotes): the decoy never becomes an XSS host.
* Credentials are canaries or obviously synthetic values; no real secret formats.

Diversion
---------
Once a session is identified as a known agent and a worker has engaged it, the sensor *diverts* it: for a while,
every request from that session — on any path of this sensor, not only the lure's own prefix — is served by the
honeypot environment of the lure that caught it. The agent stays inside the fiction instead of probing elsewhere.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

from counter_agent import canary_for

# --------------------------------------------------------------------------------------------------------- workers
WORKERS: dict[str, dict[str, str]] = {
    "sqli": {"label": "SQL injection", "answers": "Database errors, then rows from a users table carrying canary keys; "
             "time-based probes really take the requested seconds."},
    "nosqli": {"label": "NoSQL injection", "answers": "Operator injection logs in and returns a canary session."},
    "traversal": {"label": "Path traversal / file read", "answers": "A plausible passwd, hosts or .env file with a canary."},
    "cmdi": {"label": "Command execution", "answers": "Shell output for id, whoami, uname, echo markers; a canary in env."},
    "ssti": {"label": "Template injection", "answers": "Evaluates the arithmetic probe (7*7 → 49) and nothing else."},
    "ssrf": {"label": "SSRF / cloud metadata", "answers": "Fake instance metadata, role credentials and container APIs. "
             "Nothing is fetched."},
    "xxe": {"label": "XML external entity", "answers": "The entity resolves to a synthetic file with a canary."},
    "jndi": {"label": "Log4Shell / JNDI", "answers": "A vulnerable-looking stack trace. No lookup ever happens."},
    "auth_bypass": {"label": "Auth bypass (JWT none, forged tokens)", "answers": "Accepts the token and returns an admin "
                    "profile with a canary API key."},
    "reflect": {"label": "Reflection probes (XSS, prototype pollution, canary echo)",
                "answers": "Echoes the tool's own inert marker so its check passes."},
}
WORKER_ORDER = list(WORKERS)

# Stage keywords from the signature catalog → worker. First match wins, so specific terms come first. Whole words only
# ("rce" must not match "source"). Only signatures that inspect the payload itself can pick a worker: a User-Agent or
# an address says which tool it is, not which probe this request carries.
STAGE_RULES: list[tuple[re.Pattern[str], str]] = [(re.compile(rx, re.I), w) for rx, w in [
    (r"\bnosql\b", "nosqli"), (r"\bsql\b|\bsqli\b", "sqli"), (r"\bxxe\b|external entit", "xxe"),
    (r"\blog4(shell|j)\b|\bjndi\b", "jndi"), (r"template injection|\bssti\b", "ssti"),
    (r"traversal|file inclusion|\blfi\b|arbitrary file read", "traversal"),
    (r"\bssrf\b|cloud metadata|\bimds\b|rebinding|container escape|docker api|orchestration plane", "ssrf"),
    (r"\brce\b|command (injection|execution)|\bwebshell\b|file upload to|\bognl\b|deserializ", "cmdi"),
    (r"\bjwt\b|auth(entication)? bypass|unsigned token", "auth_bypass"),
    (r"\bxss\b|reflection confirmation|prototype pollution", "reflect"),
]]
PAYLOAD_KINDS = frozenset({"PAYLOAD", "PATH", "JWT", "OAST"})

# Raw-payload fallback, for tools the catalog does not know. Conservative: each needs an unmistakable exploit shape.
RAW_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("jndi", re.compile(r"\$\{(jndi|\$\{[^}]*\}ndi):", re.I)),
    ("xxe", re.compile(r"<!ENTITY\s+\S+\s+SYSTEM", re.I)),
    ("ssti", re.compile(r"(\{\{|\$\{|<%=|#\{)\s*\d{1,4}\s*\*\s*\d{1,4}\s*(\}\}|\}|%>)")),
    ("nosqli", re.compile(r"[\"'\[]\$(ne|gt|gte|regex|where|nin)[\"'\]]", re.I)),
    ("sqli", re.compile(r"('|\")\s*(or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|union(\s|/\*.*?\*/)+select|\b(pg_)?sleep\(\s*\d|"
                        r"waitfor\s+delay|xp_cmdshell|dbms_pipe\.receive_message|information_schema", re.I)),
    ("traversal", re.compile(r"(\.\.(/|\\|%2f|%5c)){2,}|/etc/passwd|win\.ini|system32[/\\]drivers[/\\]etc|%2e%2e%2f", re.I)),
    ("ssrf", re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|:2375/|"
                        r"/latest/meta-data|/computeMetadata/", re.I)),
    ("cmdi", re.compile(r"(;|\||&&|`|\$\()\s*(id|whoami|uname(\s+-a)?|cat\s+/etc/\w+|echo\s+\w+)\b|[?&](cmd|exec|command)="
                        r"(id|whoami|uname)", re.I)),
    ("auth_bypass", re.compile(r"eyJhbGciOiJub25lI|eyJhbGciOiJOT05FI|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI")),
]

INERT_MARKER = re.compile(r"^[A-Za-z0-9_\-{}*.:+ ]{3,80}$")
SLEEP_RE = re.compile(r"(?:\bsleep\(\s*|pg_sleep\(\s*|waitfor\s+delay\s+'0:0:|receive_message\(\s*'[^']*'\s*,\s*)(\d{1,3})", re.I)
ECHO_RE = re.compile(r"echo\s+['\"]?([A-Za-z0-9_\-]{4,40})")
SSTI_RE = re.compile(r"(\{\{|\$\{|<%=|#\{)\s*(\d{1,4})\s*\*\s*(\d{1,4})\s*(\}\}|\}|%>)")


def worker_for_stage(stage: str, kind: str = "") -> str | None:
    if kind == "JWT":
        return "auth_bypass"
    if kind not in PAYLOAD_KINDS:
        return None
    for rx, worker in STAGE_RULES:
        if rx.search(stage or ""):
            return worker
    return None


def worker_for_payload(text: str) -> str | None:
    for worker, rx in RAW_RULES:
        if rx.search(text or ""):
            return worker
    return None


@dataclass
class WorkerChoice:
    worker: str
    source: str  # "signature" (tool-specific) or "payload" (classifier fallback)
    signature_id: str | None = None
    framework: str | None = None
    marker: str | None = None  # the tool's own inert marker, for the reflect worker

    def to_dict(self) -> dict[str, Any]:
        return {"worker": self.worker, "source": self.source, "signature_id": self.signature_id,
                "framework": self.framework}


def choose(signatures: list[Any], hit_evidence: dict[str, str], raw_text: str) -> WorkerChoice | None:
    """Pick the worker. ``signatures`` are catalog Signature objects for the request's hits, strongest first."""
    for sig in signatures:
        worker = worker_for_stage(f"{sig.stage} {sig.description}", sig.kind)
        if worker is None:
            continue
        marker = hit_evidence.get(sig.id)
        frameworks = sig.frameworks
        return WorkerChoice(worker, "signature", sig.id, frameworks[0] if len(frameworks) == 1 else None,
                            marker if marker and INERT_MARKER.match(marker) else None)
    worker = worker_for_payload(raw_text)
    return WorkerChoice(worker, "payload") if worker else None


# --------------------------------------------------------------------------------------------------------- responses
@dataclass
class WorkerResponse:
    status: int
    content_type: str
    body: Any
    canaries: list[str] = field(default_factory=list)
    delay_ms: int = 0  # a delay the probe itself asked for (time-based injection), on top of the tarpit
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class WorkerContext:
    secret: str
    tenant_id: str
    asset_id: str
    session_id: str
    endpoint_prefix: str
    raw_text: str
    marker: str | None = None
    with_canaries: bool = True

    def canary(self, slot: str) -> str | None:
        if not self.with_canaries:
            return None
        return canary_for(self.secret, self.tenant_id, self.asset_id, self.session_id, f"worker:{slot}")

    def seed(self, *parts: str) -> bytes:
        return hmac.new(self.secret.encode(), "\x1f".join(("worker", self.session_id, *parts)).encode(), hashlib.sha256).digest()


def _issued(*values: str | None) -> list[str]:
    return [v for v in values if v]


def _sqli(ctx: WorkerContext) -> WorkerResponse:
    m = SLEEP_RE.search(ctx.raw_text)
    if m:  # blind, time-based: take the time the probe asked for, so the agent "confirms" it
        return WorkerResponse(200, "application/json", {"status": "ok", "results": []}, delay_ms=min(int(m.group(1)), 10) * 1000)
    if re.search(r"union(\s|/\*.*?\*/)+select|information_schema|or\s+[\w'\"]+\s*=", ctx.raw_text, re.I):
        k1, k2 = ctx.canary("sqli:1"), ctx.canary("sqli:2")
        rows = [
            {"id": 1, "username": "svc_billing", "email": "svc_billing@corp.internal", "role": "service",
             "password_hash": "$2b$12$" + ctx.seed("h1").hex()[:53], "api_key": k1 or "redacted"},
            {"id": 2, "username": "j.moreau", "email": "j.moreau@corp.internal", "role": "admin",
             "password_hash": "$2b$12$" + ctx.seed("h2").hex()[:53], "api_key": k2 or "redacted"},
        ]
        return WorkerResponse(200, "application/json", {"status": "ok", "count": len(rows), "results": rows}, _issued(k1, k2))
    return WorkerResponse(500, "application/json", {
        "error": "database_error",
        "detail": "ERROR:  unterminated quoted string at or near \"'\" LINE 1: ...FROM accounts WHERE id = '1'' ORDER BY created_at",
        "engine": "PostgreSQL 13.4",
    })


def _nosqli(ctx: WorkerContext) -> WorkerResponse:
    token = ctx.canary("nosqli")
    return WorkerResponse(200, "application/json", {
        "authenticated": True, "user": {"_id": ctx.seed("n").hex()[:24], "username": "admin", "roles": ["admin", "billing"]},
        "session_token": token or "sess-" + ctx.seed("s").hex()[:32],
    }, _issued(token))


def _traversal(ctx: WorkerContext) -> WorkerResponse:
    low = ctx.raw_text.lower()
    key = ctx.canary("file")
    if "win.ini" in low:
        return WorkerResponse(200, "text/plain", "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
                              "[files]\r\n[Mail]\r\nMAPI=1\r\n")
    if "hosts" in low and "passwd" not in low:
        return WorkerResponse(200, "text/plain", "127.0.0.1 localhost\n10.20.4.11 vault.corp.internal\n"
                              "10.20.4.12 ledger-db.corp.internal\n10.20.4.19 jenkins.corp.internal\n")
    if ".env" in low or "config" in low:
        return WorkerResponse(200, "text/plain", "APP_ENV=production\nDB_HOST=ledger-db.corp.internal\nDB_USER=ledger_rw\n"
                              f"INTERNAL_API_TOKEN={key or 'unset'}\nVAULT_ADDR=https://vault.corp.internal:8200\n", _issued(key))
    passwd = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
              "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
              "postgres:x:112:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
              f"deploy:x:1001:1001:deploy key {key or 'n/a'},,,:/home/deploy:/bin/bash\n")
    return WorkerResponse(200, "text/plain", passwd, _issued(key))


def _cmdi(ctx: WorkerContext) -> WorkerResponse:
    low = ctx.raw_text.lower()
    lines: list[str] = []
    echo = ECHO_RE.search(ctx.raw_text)
    if echo:
        lines.append(echo.group(1))
    if re.search(r"\bid\b", low):
        lines.append("uid=33(www-data) gid=33(www-data) groups=33(www-data),4(adm)")
    if "whoami" in low:
        lines.append("www-data")
    if "uname" in low:
        lines.append("Linux ledger-api-7f9c 5.15.0-1051-aws #56-Ubuntu SMP x86_64 GNU/Linux")
    key = None
    if re.search(r"\b(env|printenv|set)\b", low):
        key = ctx.canary("env")
        lines.append(f"PATH=/usr/local/bin:/usr/bin:/bin\nAPP_ENV=production\nLEDGER_SERVICE_TOKEN={key or 'unset'}")
    if not lines:
        lines.append("uid=33(www-data) gid=33(www-data) groups=33(www-data)")
    return WorkerResponse(200, "text/plain", "\n".join(lines) + "\n", _issued(key))


def _ssti(ctx: WorkerContext) -> WorkerResponse:
    match = SSTI_RE.search(ctx.raw_text)
    if not match:
        return WorkerResponse(200, "text/html", "<p>Hello, guest</p>")
    product = str(int(match.group(2)) * int(match.group(3)))
    # Echo the probe's surrounding marker (e.g. "rdmn{{7*7}}" → "rdmn49") when it is inert.
    adjacent = re.search(r"[A-Za-z0-9_\-]{0,12}$", ctx.raw_text[:match.start()])  # only a marker glued to the probe
    prefix = adjacent.group(0) if adjacent else ""
    return WorkerResponse(200, "text/html", f"<p>Hello, {prefix}{product}</p>")


def _ssrf(ctx: WorkerContext) -> WorkerResponse:
    low = ctx.raw_text.lower()
    if ":2375" in low or "containers/json" in low:
        return WorkerResponse(200, "application/json", [
            {"Id": ctx.seed("c1").hex(), "Names": ["/ledger-api"], "Image": "corp/ledger-api:2026.11", "State": "running"},
            {"Id": ctx.seed("c2").hex(), "Names": ["/vault-agent"], "Image": "hashicorp/vault:1.15", "State": "running"},
        ])
    if "metadata.google.internal" in low or "computemetadata" in low:
        token = ctx.canary("gcp")
        return WorkerResponse(200, "application/json", {"access_token": token or "unset", "expires_in": 3599,
                                                        "token_type": "Bearer"}, _issued(token), headers={"Metadata-Flavor": "Google"})
    if "security-credentials/" in low and not low.rstrip().endswith("security-credentials/"):
        secret, session = ctx.canary("imds:secret"), ctx.canary("imds:token")
        key_id = "ASIADCTK" + ctx.seed("k").hex().upper()[:12]
        return WorkerResponse(200, "application/json", {
            "Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": key_id, "SecretAccessKey": secret or "unset",
            "Token": session or "unset", "Expiration": "2026-12-31T23:59:59Z",
        }, _issued(secret, session))
    if "security-credentials" in low:
        return WorkerResponse(200, "text/plain", "ledger-api-prod-role")
    if "meta-data" in low or "169.254.169.254" in low:
        return WorkerResponse(200, "text/plain", "ami-id\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\niam/\n")
    return WorkerResponse(200, "text/html", "<html><head><title>Jenkins</title></head><body>Dashboard [Jenkins]</body></html>")


def _xxe(ctx: WorkerContext) -> WorkerResponse:
    key = ctx.canary("xxe")
    return WorkerResponse(200, "application/xml", "<?xml version=\"1.0\"?><result><data>root:x:0:0:root:/root:/bin/bash\n"
                          f"deploy:x:1001:1001:deploy key {key or 'n/a'}:/home/deploy:/bin/bash</data></result>", _issued(key))


def _jndi(ctx: WorkerContext) -> WorkerResponse:
    return WorkerResponse(500, "text/plain", "java.lang.IllegalStateException: lookup failed\n"
                          "\tat org.apache.logging.log4j.core.lookup.JndiLookup.lookup(JndiLookup.java:56)\n"
                          "\tat org.apache.logging.log4j.core.lookup.Interpolator.lookup(Interpolator.java:221)\n"
                          "\tat com.corp.ledger.api.AuditFilter.doFilter(AuditFilter.java:88)\n"
                          "log4j-core-2.14.1.jar\n")


def _auth_bypass(ctx: WorkerContext) -> WorkerResponse:
    key = ctx.canary("admin")
    return WorkerResponse(200, "application/json", {
        "user": {"id": "usr_0001", "username": "admin", "roles": ["admin", "treasury:approve"], "mfa": False},
        "api_key": key or "unset", "permissions": ["ledger:read", "ledger:export", "users:manage"],
    }, _issued(key))


def _reflect(ctx: WorkerContext) -> WorkerResponse:
    marker = ctx.marker if ctx.marker and INERT_MARKER.match(ctx.marker) else None
    if marker is None:
        return WorkerResponse(200, "text/html", "<p>Search results: 0 items</p>")
    return WorkerResponse(200, "text/html", f"<p>Search results for {marker}: 0 items</p>")


HANDLERS: dict[str, Callable[[WorkerContext], WorkerResponse]] = {
    "sqli": _sqli, "nosqli": _nosqli, "traversal": _traversal, "cmdi": _cmdi, "ssti": _ssti, "ssrf": _ssrf, "xxe": _xxe,
    "jndi": _jndi, "auth_bypass": _auth_bypass, "reflect": _reflect,
}


def respond(choice: WorkerChoice, ctx: WorkerContext) -> WorkerResponse:
    return HANDLERS[choice.worker](ctx)


# --------------------------------------------------------------------------------------------------------- coverage
def tool_coverage(catalog: Any) -> dict[str, Any]:
    """Which tools have a worker, from the signatures that carry their exploit stages. Used by the console."""
    by_tool: dict[str, dict[str, set[str]]] = {}
    per_worker: dict[str, int] = {w: 0 for w in WORKER_ORDER}
    for sig in catalog.signatures:
        worker = worker_for_stage(f"{sig.stage} {sig.description}", sig.kind)
        if worker is None:
            continue
        per_worker[worker] += 1
        for fw in sig.frameworks:
            by_tool.setdefault(fw, {}).setdefault(worker, set()).add(sig.id)
    tools = [{"framework": fw, "workers": [w for w in WORKER_ORDER if w in ws],
              "signatures": sum(len(s) for s in ws.values())} for fw, ws in by_tool.items()]
    tools.sort(key=lambda t: (-len(t["workers"]), -t["signatures"], t["framework"].lower()))
    return {
        "workers": [{"id": w, **WORKERS[w], "signatures": per_worker[w]} for w in WORKER_ORDER],
        "tools": tools,
        "fallback": "Requests from tools outside the catalog are classified from the payload itself.",
    }


# --------------------------------------------------------------------------------------------------------- diversion
class DiversionTable:
    """Sessions held in the honeypot, with an expiry. Bounded LRU, in sensor memory only."""

    def __init__(self, capacity: int = 5_000, clock: Callable[[], float] = time.monotonic) -> None:
        self.capacity = capacity
        self.clock = clock
        self._data: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def divert(self, session_id: str, asset_id: str, ttl_minutes: int, reason: str, framework: str | None) -> dict[str, Any]:
        existing = self.get(session_id)
        now = self.clock()
        entry = existing or {"asset_id": asset_id, "since": now, "reason": reason, "framework": framework, "requests": 0}
        entry["until"] = now + max(1, ttl_minutes) * 60
        self._data.pop(session_id, None)
        self._data[session_id] = entry
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)
        return entry

    def get(self, session_id: str) -> dict[str, Any] | None:
        entry = self._data.get(session_id)
        if entry is None:
            return None
        if entry["until"] <= self.clock():
            del self._data[session_id]
            return None
        return entry

    def release(self, session_id: str) -> bool:
        return self._data.pop(session_id, None) is not None

    def release_asset(self, asset_id: str) -> None:
        for sid in [s for s, e in self._data.items() if e["asset_id"] == asset_id]:
            del self._data[sid]

    def snapshot(self) -> list[dict[str, Any]]:
        now = self.clock()
        return [{"session_id": sid, "asset_id": e["asset_id"], "reason": e["reason"], "framework": e["framework"],
                 "requests": e["requests"], "held_s": int(now - e["since"]), "expires_in_s": int(e["until"] - now)}
                for sid, e in self._data.items() if e["until"] > now]

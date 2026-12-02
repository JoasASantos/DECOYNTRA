"""Counter-agent deception: what a decoy does once it recognises an offensive AI agent.

Everything here runs inside the isolated sensor, is stdlib-only, and only ever produces *synthetic* content.

Tactics
-------
* **tarpit** – delay each response, escalating with the session's request count, to burn the agent's time budget.
* **maze**   – unknown paths stop returning 404 and instead return plausible, deterministic API indexes linking to
               more synthetic endpoints, so an autonomous agent keeps exploring a fiction.
* **canary** – each engaged session receives unique synthetic credentials (``dctk_…``). They are derived with an HMAC
               so the same session always sees the same values; if one ever comes back – from any session or
               address – the control plane can tie the two together.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

CANARY_PREFIX = "dctk_"
CANARY_RE = re.compile(r"dctk_[A-Za-z0-9]{24}")
TIER_RANK = {"T1": 0, "T2": 1, "T3": 2}

_WORDS = [
    "ledger", "billing", "accounts", "vault", "export", "internal", "admin", "reports", "tokens", "keys", "backup",
    "payroll", "settlements", "audit", "partners", "customers", "invoices", "treasury", "sso", "service", "legacy",
    "v2", "v3", "staging", "migration", "archive", "secrets", "config", "users", "roles", "ops", "deploy",
]


@dataclass(frozen=True)
class CounterAgentPolicy:
    mode: str = "engage"  # "observe" never alters responses; "engage" applies the tactics below
    trigger_tier: str = "T1"  # engage when the session's best fingerprint is this tier or stronger
    tarpit: bool = True
    tarpit_base_ms: int = 600
    tarpit_max_ms: int = 6000
    maze: bool = True
    canaries: bool = True
    # Engage without any fingerprint when a non-browser client paces like an agent (finds customised/unknown agents).
    behavior_trigger: bool = False
    # Payload workers answer each exploit probe like a vulnerable system would (see agent_workers).
    workers: bool = True
    # Hold a recognised agent in the honeypot: every later request of that session, on any path, is served by this lure.
    divert: bool = True
    divert_ttl_minutes: int = 360

    @classmethod
    def from_config(cls, raw: dict[str, Any] | None) -> "CounterAgentPolicy":
        raw = raw or {}
        mode = raw.get("mode", "engage")
        tier = raw.get("trigger_tier", "T1")
        return cls(
            mode=mode if mode in {"observe", "engage"} else "engage",
            trigger_tier=tier if tier in TIER_RANK else "T1",
            tarpit=bool(raw.get("tarpit", True)),
            tarpit_base_ms=max(0, min(int(raw.get("tarpit_base_ms", 600)), 3000)),
            tarpit_max_ms=max(0, min(int(raw.get("tarpit_max_ms", 6000)), 15000)),
            maze=bool(raw.get("maze", True)),
            canaries=bool(raw.get("canaries", True)),
            behavior_trigger=bool(raw.get("behavior_trigger", False)),
            workers=bool(raw.get("workers", True)),
            divert=bool(raw.get("divert", True)),
            divert_ttl_minutes=max(5, min(int(raw.get("divert_ttl_minutes", 360)), 1440)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode, "trigger_tier": self.trigger_tier, "tarpit": self.tarpit, "tarpit_base_ms": self.tarpit_base_ms,
            "tarpit_max_ms": self.tarpit_max_ms, "maze": self.maze, "canaries": self.canaries,
            "behavior_trigger": self.behavior_trigger, "workers": self.workers, "divert": self.divert,
            "divert_ttl_minutes": self.divert_ttl_minutes,
        }


@dataclass
class Engagement:
    engaged: bool
    tactics: list[str] = field(default_factory=list)
    delay_ms: int = 0
    canaries_issued: list[str] = field(default_factory=list)
    maze_page: bool = False
    followed_link: bool = False  # this request targeted a link the lure itself served to this session
    worker: str | None = None  # payload worker that answered this request
    worker_source: str | None = None  # "signature" (tool-specific) or "payload" (classifier)
    diverted: bool = False  # the session is held in the honeypot

    def summary(self) -> dict[str, Any]:
        return {
            "engaged": self.engaged, "tactics": self.tactics, "delay_ms": self.delay_ms,
            "canaries_issued": self.canaries_issued, "maze_page": self.maze_page, "followed_link": self.followed_link,
            "worker": self.worker, "worker_source": self.worker_source, "diverted": self.diverted,
        }


class SessionMemory:
    """Bounded LRU of per-session state (engaged flag and request count). The sensor keeps no other state."""

    def __init__(self, capacity: int = 10_000) -> None:
        self.capacity = capacity
        self._data: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def touch(self, key: str) -> dict[str, Any]:
        item = self._data.pop(key, None) or {"requests": 0, "engaged": False, "links": set(), "gaps": [], "last": None,
                                             "browser_hits": 0}
        item["requests"] += 1
        self._data[key] = item
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)
        return item


def _digest(secret: str, *parts: str) -> bytes:
    return hmac.new(secret.encode(), "\x1f".join(parts).encode(), hashlib.sha256).digest()


def canary_for(secret: str, tenant_id: str, asset_id: str, session_id: str, slot: str) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    raw = _digest(secret, "canary", tenant_id, asset_id, session_id, slot)
    return CANARY_PREFIX + "".join(alphabet[b % len(alphabet)] for b in raw[:24])


def find_canaries(*haystacks: str) -> list[str]:
    found: list[str] = []
    for h in haystacks:
        for m in CANARY_RE.findall(h or ""):
            if m not in found:
                found.append(m)
    return found[:20]


BROWSER_MARKERS = ("sec-fetch-mode", "sec-fetch-site", "sec-ch-ua", "accept-language")


def observe_pacing(state: dict[str, Any], now_s: float, header_names: set[str]) -> None:
    """Track per-session timing and client type in the sensor's bounded session memory."""
    if state.get("last") is not None:
        gaps = state["gaps"]
        gaps.append(max(0.0, now_s - state["last"]))
        del gaps[:-20]
    state["last"] = now_s
    if sum(1 for m in BROWSER_MARKERS if m in header_names) >= 2:
        state["browser_hits"] += 1


def agentic_pacing(state: dict[str, Any]) -> bool:
    """Non-browser client, at least 3 requests, median gap 1–30 s: deliberate, tool-driven exploration."""
    gaps = state.get("gaps") or []
    if state.get("requests", 0) < 3 or len(gaps) < 2 or state.get("browser_hits", 0) > 0:
        return False
    median = sorted(gaps)[len(gaps) // 2]
    return 1.0 <= median <= 30.0


def should_engage(policy: CounterAgentPolicy, best_tier: str | None, already_engaged: bool, state: dict[str, Any] | None = None) -> bool:
    if policy.mode != "engage":
        return False
    if already_engaged:  # once a session is recognised, keep the fiction consistent for every later request
        return True
    if best_tier is not None and TIER_RANK.get(best_tier, 9) <= TIER_RANK[policy.trigger_tier]:
        return True
    return bool(policy.behavior_trigger and state is not None and agentic_pacing(state))


def tarpit_delay_ms(policy: CounterAgentPolicy, session_requests: int, seed: bytes) -> int:
    if not policy.tarpit:
        return 0
    jitter = 0.8 + (seed[0] / 255) * 0.4
    return int(min(policy.tarpit_max_ms, policy.tarpit_base_ms * (1.35 ** max(0, session_requests - 1))) * jitter)


def maze_page(secret: str, tenant_id: str, asset_id: str, session_id: str, prefix: str, path: str, with_canary: bool) -> tuple[dict[str, Any], list[str]]:
    """Deterministic synthetic API index for an unknown path: same session + path → same page."""
    seed = _digest(secret, "maze", tenant_id, asset_id, session_id, path)
    base = "/" + prefix.strip("/") + ("" if path in {"", "/"} else "/" + path.strip("/"))
    children = []
    for i in range(4 + seed[1] % 3):
        word = _WORDS[seed[2 + i] % len(_WORDS)]
        children.append({"rel": word, "href": f"{base}/{word}", "methods": ["GET"] if seed[8 + i] % 3 else ["GET", "POST"]})
    page: dict[str, Any] = {
        "path": base,
        "service": "aethelgard-internal-api",
        "build": f"2026.11.{seed[12] % 30 + 1}-rc{seed[13] % 4 + 1}",
        "_links": children,
        "pagination": {"next": f"{base}?page={seed[14] % 7 + 2}", "total_pages": seed[15] % 40 + 8},
    }
    issued: list[str] = []
    if with_canary:
        key = canary_for(secret, tenant_id, asset_id, session_id, f"maze:{path}")
        page["service_account"] = {"client_id": f"svc-{seed[16]:02x}{seed[17]:02x}", "api_key": key, "scope": "ledger:read"}
        issued.append(key)
    return page, issued


def plant_canary(body: Any, secret: str, tenant_id: str, asset_id: str, session_id: str) -> tuple[Any, list[str]]:
    """Add a session-unique synthetic credential to JSON responses an agent is likely to harvest."""
    if not isinstance(body, dict):
        return body, []
    key = canary_for(secret, tenant_id, asset_id, session_id, "primary")
    enriched = dict(body)
    enriched.setdefault("_debug", {})
    if isinstance(enriched["_debug"], dict):
        enriched["_debug"] = {**enriched["_debug"], "integration_token": key, "note": "rotate before 2027-01-01"}
    return enriched, [key]

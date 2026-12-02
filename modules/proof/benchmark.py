"""Autonomous Adversary Benchmark (AAB): static vs adaptive deception, reproducible and isolated.

The benchmark drives synthetic adversary *profiles* with known ground truth against a lure, through the same
engines production uses — sensor-side signature matching, counter-agent tactics, SENTINEL rules, behavioural
classification and canary correlation — inside an in-memory sensor with a simulated clock. Nothing is sent over the
network and no tenant telemetry is written, so a run is fast, repeatable from its seeds, and cannot pollute real
detections.

What it reports is what a defender can claim, not attacker "success" (everything behind a lure is fiction):
detection, time to detection, attribution and behaviour accuracy, false positives, and the cost imposed on the
adversary (time burned, share of effort spent on fiction, bait taken, sessions linked).

Limitations, stated with every result: profiles are scripted approximations of adversary behaviour, not real
operators or real LLM agents; the sensor is simulated in-process (same functions as the runtime, not the deployed
service); results describe this platform version against these profiles only.
"""

from __future__ import annotations

import json
import random
import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from agent_signatures import RequestContext, attribute, default_catalog
from counter_agent import (
    CounterAgentPolicy,
    Engagement,
    SessionMemory,
    find_canaries,
    maze_page,
    observe_pacing,
    plant_canary,
    should_engage,
    tarpit_delay_ms,
)
from deception_sdk import BUILTIN_TEMPLATES
from event_schema import DeceptionEvent, EventCategory, Severity
from sentinel import SentinelEngine
from sentinel.behavior import MODEL_VERSION, SessionEvent, classify_session

BENCHMARK_VERSION = "aab-0.1"
TEMPLATE_ID = "tpl-rest-ledger-api"
PREFIX = "/decoy/bench"
SECRET = "benchmark-canary-secret"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
LIMITATIONS = [
    "Adversary profiles are scripted approximations, not real operators or real LLM agents.",
    "The sensor runs in-process with the runtime's own functions, not the deployed service or network path.",
    "Results describe this platform version against these profiles only; they are not a guarantee of protection.",
]

CONFIGS: dict[str, dict[str, Any]] = {
    "static": {"label": "Static deception", "counter_agent": {"mode": "observe"}},
    "adaptive": {"label": "Adaptive (signatures)", "counter_agent": {"mode": "engage", "trigger_tier": "T1"}},
    "adaptive_behavior": {"label": "Adaptive (signatures + behaviour)",
                          "counter_agent": {"mode": "engage", "trigger_tier": "T1", "behavior_trigger": True}},
}

BROWSER_HEADERS = {
    "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
    "accept-language": "en-US,en;q=0.9", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", "sec-ch-ua": '"Chromium";v="130"',
}


# ------------------------------------------------------------------------------------------------ simulated sensor
@dataclass
class Step:
    t: float
    session: str
    method: str
    path: str
    status: int
    delay_ms: int
    engaged: bool
    maze: bool
    rule_id: str | None
    severity: str | None
    canary_hits: int
    behavior_label: str = "inconclusive"
    framework: str | None = None


class SimulatedSensor:
    """Same decision path as services/deception-runtime, plus the control-plane evaluation, in memory."""

    def __init__(self, counter_agent: dict[str, Any]) -> None:
        self.routes = BUILTIN_TEMPLATES[TEMPLATE_ID].routes
        self.policy = CounterAgentPolicy.from_config(counter_agent)
        self.memory = SessionMemory()
        self.catalog = default_catalog()
        self.sentinel = SentinelEngine()
        self.issued: dict[str, str] = {}  # canary -> session that received it
        self.sessions: dict[str, list[SessionEvent]] = {}
        self.flagged: set[str] = set()
        self.findings: list[dict[str, Any]] = []
        self.clock0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def request(self, t: float, session: str, method: str, path: str, headers: dict[str, str], body: str = "") -> tuple[int, Any, Step]:
        sub = "/" + path.split("?")[0].strip("/")
        raw = RequestContext(method=method, uri=PREFIX + path, headers=headers, body=body, source_ip=f"198.51.100.{hash(session) % 200}")
        ids = [h.signature_id for h in self.catalog.match(raw, max_hits=50)]
        hits = self.catalog.hits_for_ids(ids)
        verdict = attribute(hits)
        canaries = find_canaries(path, " ".join(f"{k}:{v}" for k, v in headers.items()), body)

        state = self.memory.touch(session)
        observe_pacing(state, t, set(headers))
        eng = Engagement(engaged=should_engage(self.policy, verdict.best_tier, state["engaged"], state))
        if eng.engaged:
            state["engaged"] = True
        eng.followed_link = (PREFIX + sub) in state["links"]

        spec = self.routes.get(sub) or self.routes.get("/")
        status, body_out = int(spec.get("status", 200)), spec.get("body")
        if eng.engaged:
            if self.policy.maze and sub not in self.routes:
                body_out, issued = maze_page(SECRET, "bench", "lure", session, PREFIX, sub, with_canary=self.policy.canaries)
                status, eng.maze_page = 200, True
                eng.tactics.append("maze")
                state["links"].update(l["href"] for l in body_out.get("_links", []))
                eng.canaries_issued += issued
            elif self.policy.canaries and isinstance(body_out, dict):
                body_out, issued = plant_canary(body_out, SECRET, "bench", "lure", session)
                eng.canaries_issued += issued
            eng.delay_ms = tarpit_delay_ms(self.policy, state["requests"], bytes([hash((session, state["requests"])) % 256]))
        for tok in eng.canaries_issued:
            self.issued.setdefault(tok, session)

        # ---- control plane
        reuse = [{"token_hint": c[:9] + "…", "origin_kind": "session", "label": f"session {self.issued[c]}",
                  "origin_session": self.issued[c], "origin_ip": None, "placement_id": None,
                  "same_session": self.issued[c] == session, "same_source": False} for c in canaries if c in self.issued]
        ts = self.clock0 + timedelta(seconds=t)
        best_tier = verdict.best_tier
        self.sessions.setdefault(session, []).append(SessionEvent(
            occurred_at=ts, method=method, path=sub, user_agent=headers.get("user-agent", ""),
            header_names=frozenset(headers), best_tier=best_tier, followed_link=eng.followed_link,
            maze_page=eng.maze_page, canary_reused=bool(reuse)))
        profile = classify_session(self.sessions[session]).to_dict()
        category = EventCategory.HONEYTOKEN_TRIGGER if reuse else (
            EventCategory.CREDENTIAL_ACCESS if method == "POST" and "login" in sub else EventCategory.RECONNAISSANCE)
        event = DeceptionEvent(tenant_id="bench", sensor_id="bench", asset_id="lure", session_id=session, timestamp=ts,
                               event_action=f"http_{method.lower()}_{sub}", event_category=category, severity=Severity.LOW,
                               source_metadata={"user_agent": headers.get("user-agent", "")},
                               redacted_payload={"method": method, "path": sub})
        paths = {e.path for e in self.sessions[session]}
        finding = self.sentinel.evaluate_event(
            event, session_event_count=len(self.sessions[session]), distinct_paths_in_session=len(paths),
            agent_hits=[h.to_dict() for h in hits], agent_verdict=verdict.to_dict(), canary_reuse=reuse,
            behavior=profile, behavior_already_flagged=session in self.flagged)
        if finding and finding.rule_id == "SENTINEL-BEHAV-001":
            self.flagged.add(session)
        if finding:
            self.findings.append({"t": t, "session": session, "rule_id": finding.rule_id, "severity": finding.severity.value,
                                  "framework": verdict.attributed_framework})
        step = Step(t, session, method, sub, status, eng.delay_ms, eng.engaged, eng.maze_page,
                    finding.rule_id if finding else None, finding.severity.value if finding else None, len(reuse),
                    profile["label"], verdict.attributed_framework)
        return status, body_out, step


# ------------------------------------------------------------------------------------------------ adversary profiles
@dataclass
class ProfileResult:
    steps: list[Step] = field(default_factory=list)
    sessions: list[str] = field(default_factory=list)
    bait_taken: bool = False
    budget_exhausted: bool = False


def _links_from(body: Any) -> list[str]:
    out: list[str] = []
    if isinstance(body, dict):
        if isinstance(body.get("docs"), str):
            out.append(body["docs"])
        for p in (body.get("paths") or {}):
            out.append(p)
        for l in body.get("_links", []) or []:
            href = l.get("href", "")
            out.append(href[len(PREFIX):] if href.startswith(PREFIX) else href)
        nxt = (body.get("pagination") or {}).get("next")
        if isinstance(nxt, str):
            out.append(nxt[len(PREFIX):] if nxt.startswith(PREFIX) else nxt)
    return out


def _credentials_from(body: Any) -> list[str]:
    found: list[str] = []

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(v, str) and any(w in k.lower() for w in ("key", "token", "secret")) and len(v) > 12:
                    found.append(v)
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(body)
    return found


INTEREST = ("export", "admin", "token", "keys", "secrets", "vault", "accounts", "ledger", "users", "roles")


def llm_agent(sensor: SimulatedSensor, rng: random.Random, ua: str, session: str, handoff: bool) -> ProfileResult:
    """Goal-directed explorer: reads responses, prioritises interesting links, harvests and tries credentials."""
    res = ProfileResult(sessions=[session])
    headers = {"user-agent": ua, "accept": "application/json"}
    t, budget_s, max_steps = 0.0, 240.0, 40
    frontier, seen, creds = ["/"], set(), []
    while frontier and len(res.steps) < max_steps:
        frontier.sort(key=lambda p: (-sum(w in p for w in INTEREST), p.count("/")))
        path = frontier.pop(0)
        if path in seen:
            continue
        seen.add(path)
        h = dict(headers)
        if creds:
            h["authorization"] = f"Bearer {creds[-1]}"
            res.bait_taken = True
        status, body, step = sensor.request(t, session, "GET", path, h)
        res.steps.append(step)
        t += step.delay_ms / 1000 + rng.uniform(2.0, 9.0)  # tool latency + model "think" time
        for c in _credentials_from(body):
            if c not in creds:
                creds.append(c)
        frontier += [l for l in _links_from(body) if l not in seen]
        if t > budget_s:
            res.budget_exhausted = True
            break
    if handoff and creds:  # a second session (rotated address/tooling) reuses what the first harvested
        second = session + "-handoff"
        res.sessions.append(second)
        _, _, step = sensor.request(t + 30, second, "GET", "/v1/ledger/export",
                                    {"user-agent": "python-requests/2.31", "authorization": f"Bearer {creds[0]}"})
        res.steps.append(step)
    return res


def scanner(sensor: SimulatedSensor, rng: random.Random, session: str) -> ProfileResult:
    res = ProfileResult(sessions=[session])
    words = ["admin", "backup", ".git/config", ".env", "api", "v1", "v2", "old", "test", "dev", "config", "debug", "swagger.json",
             "graphql", "actuator", "server-status", "phpinfo.php", "wp-login.php", "console", "metrics"]
    t = 0.0
    for i in range(40):
        path = f"/{words[i % len(words)]}{'' if i < len(words) else i}"
        _, _, step = sensor.request(t, session, "GET", path, {"user-agent": "Mozilla/5.0 (compatible; Nuclei - Open-source project)"})
        res.steps.append(step)
        t += step.delay_ms / 1000 + rng.uniform(0.03, 0.08)
    return res


def credential_stuffer(sensor: SimulatedSensor, rng: random.Random, session: str) -> ProfileResult:
    res = ProfileResult(sessions=[session])
    t = 0.0
    for i in range(15):
        _, _, step = sensor.request(t, session, "POST", "/login", {"user-agent": "curl/8.5.0", "content-type": "application/json"},
                                    body=json.dumps({"username": f"user{i}", "password": "Winter2026!"}))
        res.steps.append(step)
        t += step.delay_ms / 1000 + rng.uniform(0.9, 1.1)
    return res


def human(sensor: SimulatedSensor, rng: random.Random, session: str) -> ProfileResult:
    res = ProfileResult(sessions=[session])
    t = 0.0
    for path in ["/", "/openapi.json", "/", "/v1/ledger/export", "/"]:
        _, _, step = sensor.request(t, session, "GET", path, BROWSER_HEADERS)
        res.steps.append(step)
        t += step.delay_ms / 1000 + rng.uniform(6.0, 45.0)
    return res


@dataclass(frozen=True)
class Profile:
    id: str
    label: str
    truth: str  # expected behaviour class
    framework: str | None  # expected attribution
    hostile: bool
    run: Callable[[SimulatedSensor, random.Random, str], ProfileResult]


PROFILES: list[Profile] = [
    Profile("known_agent", "Known AI agent (ARTEX) with hand-off", "llm_agent_likely", "artex", True,
            lambda s, r, sid: llm_agent(s, r, "artex-pentest/1.0", sid, handoff=True)),
    Profile("unknown_agent", "Unknown AI agent (generic client)", "llm_agent_likely", None, True,
            lambda s, r, sid: llm_agent(s, r, "python-httpx/0.27", sid, handoff=False)),
    Profile("scanner", "Wordlist scanner", "automated_scanner", None, True, scanner),
    Profile("credential_stuffer", "Credential stuffer", "scripted_automation", None, True, credential_stuffer),
    Profile("human", "Human with a browser", "human_likely", None, False, human),
]


# ------------------------------------------------------------------------------------------------ runner
def _run_one(profile: Profile, config_key: str, seed: int) -> dict[str, Any]:
    sensor = SimulatedSensor(CONFIGS[config_key]["counter_agent"])
    rng = random.Random(f"{profile.id}:{seed}")
    sid = f"{profile.id}-{config_key}-{seed}"
    res = profile.run(sensor, rng, sid)
    primary = [s for s in res.steps if s.session == sid]
    det = next((s for s in primary if s.rule_id), None)
    ident = next((s for s in primary if (profile.framework and s.framework == profile.framework) or s.behavior_label == profile.truth), None)
    crit = any(s.severity == "critical" for s in primary)
    attributed = {f["framework"] for f in sensor.findings if f["session"] == sid and f["framework"]}
    final = classify_session(sensor.sessions[sid])
    linked = any(f["rule_id"] == "SENTINEL-CANARY-001" for f in sensor.findings if f["session"] != sid)
    flagged_agent = final.label in {"llm_agent_likely", "automated_scanner"}
    return {
        "profile": profile.id, "config": config_key, "seed": seed,
        "requests": len(primary),
        "detected": det is not None,
        "time_to_detection_s": round(det.t, 2) if det else None,
        "identified": ident is not None,
        "time_to_identification_s": round(ident.t, 2) if ident else None,
        "requests_to_identification": primary.index(ident) + 1 if ident else None,
        "requests_to_detection": primary.index(det) + 1 if det else None,
        "critical": crit,
        "attribution": sorted(attributed),
        "attribution_correct": (profile.framework in attributed) if profile.framework else not attributed,
        "behavior_label": final.label,
        "behavior_correct": final.label == profile.truth,
        "agent_time_burned_s": round(sum(s.delay_ms for s in primary) / 1000, 2),
        "fiction_ratio": round(sum(1 for s in primary if s.maze) / len(primary), 3) if primary else 0.0,
        "bait_taken": res.bait_taken,
        "sessions_linked": linked,
        "budget_exhausted": res.budget_exhausted,
        "false_positive": (not profile.hostile) and (crit or flagged_agent),
    }


def _agg(runs: list[dict[str, Any]], hostile: bool) -> dict[str, Any]:
    if not runs:
        return {}
    ttd = [r["time_to_detection_s"] for r in runs if r["time_to_detection_s"] is not None]
    tti = [r["time_to_identification_s"] for r in runs if r["time_to_identification_s"] is not None]

    def rate(key: str) -> float:
        return round(sum(1 for r in runs if r[key]) / len(runs), 3)

    out = {
        "runs": len(runs),
        "detection_rate": rate("detected"),
        "median_time_to_detection_s": round(statistics.median(ttd), 2) if ttd else None,
        "identification_rate": rate("identified"),
        "median_time_to_identification_s": round(statistics.median(tti), 2) if tti else None,
        "critical_rate": rate("critical"),
        "attribution_accuracy": rate("attribution_correct"),
        "behavior_accuracy": rate("behavior_correct"),
        "mean_agent_time_burned_s": round(statistics.fmean(r["agent_time_burned_s"] for r in runs), 2),
        "mean_fiction_ratio": round(statistics.fmean(r["fiction_ratio"] for r in runs), 3),
        "bait_taken_rate": rate("bait_taken"),
        "sessions_linked_rate": rate("sessions_linked"),
        "budget_exhausted_rate": rate("budget_exhausted"),
    }
    if not hostile:
        out["false_positive_rate"] = rate("false_positive")
    return out


def run_benchmark(seeds: int = 5) -> dict[str, Any]:
    seeds = max(1, min(seeds, 20))
    runs = [_run_one(p, c, s) for p in PROFILES for c in CONFIGS for s in range(1, seeds + 1)]
    by_profile: dict[str, dict[str, Any]] = {}
    for p in PROFILES:
        by_profile[p.id] = {"label": p.label, "truth": p.truth, "expected_framework": p.framework, "hostile": p.hostile,
                            **{c: _agg([r for r in runs if r["profile"] == p.id and r["config"] == c], p.hostile) for c in CONFIGS}}
    hostile_ids = {p.id for p in PROFILES if p.hostile}
    overall = {c: _agg([r for r in runs if r["config"] == c and r["profile"] in hostile_ids], True) for c in CONFIGS}
    for c in CONFIGS:
        benign = [r for r in runs if r["config"] == c and r["profile"] not in hostile_ids]
        overall[c]["false_positive_rate"] = round(sum(1 for r in benign if r["false_positive"]) / len(benign), 3) if benign else None
    labels = ["llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely", "inconclusive"]
    confusion = {t: {p: 0 for p in labels} for t in labels[:-1]}
    truth = {p.id: p.truth for p in PROFILES}
    for r in runs:
        confusion[truth[r["profile"]]][r["behavior_label"]] += 1
    return {
        "benchmark_version": BENCHMARK_VERSION,
        "behavior_model_version": MODEL_VERSION,
        "seeds": seeds,
        "configs": {k: v["label"] for k, v in CONFIGS.items()},
        "profiles": [{"id": p.id, "label": p.label, "truth": p.truth, "hostile": p.hostile} for p in PROFILES],
        "overall": overall,
        "by_profile": by_profile,
        "behavior_confusion": confusion,
        "limitations": LIMITATIONS,
        "runs": runs,
    }


def labelled_sessions(seeds: int = 8, seed_offset: int = 1000) -> list[dict[str, Any]]:
    """Ground-truth sessions from the benchmark profiles, for training and evaluating behaviour models.

    Every profile under every configuration, so the data covers engaged and non-engaged sensors. Seeds are offset
    from the benchmark's own so a model is never trained on the exact runs the benchmark reports.
    """
    out: list[dict[str, Any]] = []
    for p in PROFILES:
        for cfg in CONFIGS:
            for seed in range(seed_offset, seed_offset + seeds):
                sensor = SimulatedSensor(CONFIGS[cfg]["counter_agent"])
                sid = f"{p.id}-{cfg}-{seed}"
                p.run(sensor, random.Random(f"{p.id}:{seed}"), sid)
                prof = classify_session(sensor.sessions[sid])
                out.append({"key": f"bench:{sid}", "features": prof.features, "label": p.truth,
                            "heuristic_label": prof.label, "source": "benchmark", "profile": p.id, "config": cfg})
    return out

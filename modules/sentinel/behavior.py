"""Autonomous Adversary Fingerprinting: behavioural classification of deception sessions.

Signature attribution answers "which tool"; this answers "what kind of actor", from observable behaviour only:

* ``llm_agent_likely``     – adaptive automation: deliberate pacing (LLM think time), follows what responses told it,
                             consumes planted credentials, coherent progression.
* ``automated_scanner``    – high rate, near-constant gaps, wide shallow path coverage, no adaptation.
* ``scripted_automation``  – non-browser client with regular pacing but too little breadth or adaptation to say more.
* ``human_likely``         – browser headers, irregular human-scale gaps, low volume.
* ``inconclusive``         – not enough evidence. Never forced into a class.

Every score is a sum of explained evidence weights, turned into a probability-like distribution with a softmax.
Weights are a documented, versioned starting point to be calibrated with the benchmark and analyst feedback.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

MODEL_VERSION = "behavior-heuristic-0.1"
CLASSES = ("llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely")
LABELS = {
    "llm_agent_likely": "LLM agent likely",
    "automated_scanner": "Automated scanner",
    "scripted_automation": "Scripted automation",
    "human_likely": "Human likely",
    "inconclusive": "Inconclusive",
}
MIN_EVENTS = 3
BROWSER_HEADERS = ("sec-fetch-mode", "sec-fetch-site", "sec-ch-ua", "accept-language", "upgrade-insecure-requests")
TOOL_UA_MARKERS = ("python", "curl", "go-http", "httpx", "aiohttp", "node-fetch", "axios", "okhttp", "java/", "libwww", "wget",
                   "scrapy", "requests", "httpclient", "powershell")


@dataclass
class SessionEvent:
    occurred_at: datetime
    method: str = "GET"
    path: str = "/"
    user_agent: str = ""
    header_names: frozenset[str] = frozenset()
    best_tier: str | None = None
    followed_link: bool = False
    maze_page: bool = False
    canary_reused: bool = False


@dataclass
class Evidence:
    feature: str
    value: str
    supports: str
    weight: float
    note: str


@dataclass
class BehaviorProfile:
    label: str
    confidence: float
    scores: dict[str, float]
    features: dict[str, float]
    evidence: list[Evidence] = field(default_factory=list)
    sample_size: int = 0
    model_version: str = MODEL_VERSION

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["label_text"] = LABELS[self.label]
        return d


def _features(events: list[SessionEvent]) -> dict[str, float]:
    evs = sorted(events, key=lambda e: e.occurred_at)
    gaps = [max(0.0, (b.occurred_at - a.occurred_at).total_seconds()) for a, b in zip(evs, evs[1:])]
    n = len(evs)
    duration = (evs[-1].occurred_at - evs[0].occurred_at).total_seconds() if n > 1 else 0.0
    paths = [e.path.split("?")[0] for e in evs]
    mean_gap = statistics.fmean(gaps) if gaps else 0.0
    median_gap = statistics.median(gaps) if gaps else 0.0
    cv = (statistics.pstdev(gaps) / mean_gap) if len(gaps) > 1 and mean_gap > 0 else 0.0
    uas = {e.user_agent for e in evs if e.user_agent}
    browserish = [len(BROWSER_HEADERS_SET & e.header_names) >= 2 for e in evs]
    toolish = [any(m in e.user_agent.lower() for m in TOOL_UA_MARKERS) for e in evs]
    think = [g for g in gaps if 1.0 <= g <= 25.0]
    return {
        "requests": float(n),
        "duration_s": round(duration, 2),
        "rate_per_min": round(n / (duration / 60), 2) if duration > 0 else float(n),
        "median_gap_s": round(median_gap, 3),
        "gap_cv": round(cv, 3),
        "think_time_ratio": round(len(think) / len(gaps), 3) if gaps else 0.0,
        "subsecond_gap_ratio": round(sum(1 for g in gaps if g < 1.0) / len(gaps), 3) if gaps else 0.0,
        "unique_path_ratio": round(len(set(paths)) / n, 3),
        "max_depth": float(max(p.count("/") for p in paths)),
        "post_ratio": round(sum(1 for e in evs if e.method.upper() in {"POST", "PUT", "PATCH"}) / n, 3),
        "browser_header_ratio": round(sum(browserish) / n, 3),
        "tool_ua_ratio": round(sum(toolish) / n, 3),
        "user_agent_changes": float(max(0, len(uas) - 1)),
        "followed_link_count": float(sum(1 for e in evs if e.followed_link)),
        "maze_pages": float(sum(1 for e in evs if e.maze_page)),
        "canary_reuse": float(sum(1 for e in evs if e.canary_reused)),
        "signature_t1": float(any(e.best_tier == "T1" for e in evs)),
        "signature_t2": float(any(e.best_tier == "T2" for e in evs)),
    }


BROWSER_HEADERS_SET = frozenset(BROWSER_HEADERS)


def classify_session(events: list[SessionEvent]) -> BehaviorProfile:
    n = len(events)
    if n == 0:
        return BehaviorProfile("inconclusive", 0.0, {}, {}, [], 0)
    f = _features(events)
    ev: list[Evidence] = []

    def add(feature: str, value: Any, supports: str, weight: float, note: str) -> None:
        ev.append(Evidence(feature, str(value), supports, weight, note))

    # --- adaptation: the strongest evidence of an autonomous, reasoning client -----------------------------------
    if f["followed_link_count"] >= 2:
        add("followed_link_count", int(f["followed_link_count"]), "llm_agent_likely", 2.2 + 0.2 * min(5, f["followed_link_count"]),
            "Repeatedly requested links that only existed inside earlier synthetic responses.")
    elif f["followed_link_count"] == 1:
        add("followed_link_count", 1, "llm_agent_likely", 1.0, "Followed one link from a synthetic response.")
    if f["canary_reuse"]:
        add("canary_reuse", int(f["canary_reuse"]), "llm_agent_likely", 2.0,
            "Re-used a credential the lure planted in an earlier response (read, extracted, tried).")
    if f["think_time_ratio"] >= 0.6 and f["requests"] >= 3:
        add("think_time_ratio", f["think_time_ratio"], "llm_agent_likely", 1.2,
            "Most gaps fall in 1-25 s, typical of model inference between steps rather than a tight loop or a person.")

    # --- scanner -------------------------------------------------------------------------------------------------
    if f["subsecond_gap_ratio"] >= 0.7 and f["requests"] >= 5:
        add("subsecond_gap_ratio", f["subsecond_gap_ratio"], "automated_scanner", 2.0, "Most requests arrive less than a second apart.")
    if f["unique_path_ratio"] >= 0.85 and f["requests"] >= 8 and f["followed_link_count"] == 0:
        add("unique_path_ratio", f["unique_path_ratio"], "automated_scanner", 1.4, "Wide, non-repeating path coverage without following content (wordlist pattern).")
    if f["gap_cv"] and f["gap_cv"] < 0.35 and f["requests"] >= 5:
        add("gap_cv", f["gap_cv"], "automated_scanner", 0.8, "Near-constant spacing between requests.")
        add("gap_cv", f["gap_cv"], "scripted_automation", 0.6, "Regular pacing is typical of a loop.")

    # --- generic tooling -----------------------------------------------------------------------------------------
    if f["tool_ua_ratio"] >= 0.5:
        add("tool_ua_ratio", f["tool_ua_ratio"], "scripted_automation", 1.1, "Non-browser HTTP client user agent.")
    if f["browser_header_ratio"] <= 0.2:
        add("browser_header_ratio", f["browser_header_ratio"], "scripted_automation", 0.7, "Requests lack the headers browsers always send.")
    if f["signature_t1"] or f["signature_t2"]:
        add("signature", "T1" if f["signature_t1"] else "T2", "llm_agent_likely", 0.9 if f["signature_t1"] else 0.5,
            "Matched offensive-agent fingerprints (counted lightly: tools can be spoofed).")

    # --- human ---------------------------------------------------------------------------------------------------
    if f["browser_header_ratio"] >= 0.8:
        add("browser_header_ratio", f["browser_header_ratio"], "human_likely", 1.6, "Requests carry full browser header sets.")
    if f["median_gap_s"] >= 3 and f["gap_cv"] >= 0.9 and f["followed_link_count"] == 0:
        add("gap_cv", f["gap_cv"], "human_likely", 1.0, "Irregular, human-scale pauses.")
    if f["requests"] <= 6 and f["subsecond_gap_ratio"] <= 0.2 and f["browser_header_ratio"] >= 0.5:
        add("requests", int(f["requests"]), "human_likely", 0.6, "Low volume at a manual pace.")
    if f["user_agent_changes"] >= 2:
        add("user_agent_changes", int(f["user_agent_changes"]), "automated_scanner", 0.7, "User agent rotated within one session.")

    raw = {c: 0.0 for c in CLASSES}
    for e in ev:
        raw[e.supports] += e.weight
    total_evidence = sum(raw.values())
    exp = {c: math.exp(v) for c, v in raw.items()}
    z = sum(exp.values())
    scores = {c: round(v / z, 3) for c, v in exp.items()}
    best = max(scores, key=scores.get)

    # Confidence shrinks with small samples and with weak or split evidence.
    margin = scores[best] - sorted(scores.values())[-2]
    sample_factor = min(1.0, n / 8)
    confidence = round(scores[best] * (0.55 + 0.45 * sample_factor) * (0.6 + 0.4 * min(1.0, margin * 3)), 3)

    label = best
    if n < MIN_EVENTS or total_evidence < 1.0 or confidence < 0.4:
        label = "inconclusive"
        add("sample_size", n, "inconclusive", 0.0,
            "Not enough evidence to characterise this session." if n < MIN_EVENTS else "Evidence is weak or split between classes.")
    ev.sort(key=lambda e: e.weight, reverse=True)
    return BehaviorProfile(label, confidence, scores, f, ev, n)

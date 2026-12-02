"""Behavioural fingerprinting: each archetype lands in its class, thin evidence stays inconclusive."""

from datetime import datetime, timedelta, timezone

from sentinel.behavior import SessionEvent, classify_session

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
BROWSER = frozenset({"sec-fetch-mode", "sec-fetch-site", "sec-ch-ua", "accept-language", "user-agent", "accept"})
SCRIPT = frozenset({"user-agent", "accept"})


def seq(gaps, **kw):
    t, out = T0, []
    paths = kw.pop("paths", None)
    for i, g in enumerate([0, *gaps]):
        t += timedelta(seconds=g)
        out.append(SessionEvent(occurred_at=t, path=paths[i] if paths else f"/p{i}", **{k: (v(i) if callable(v) else v) for k, v in kw.items()}))
    return out


def test_adaptive_agent_is_llm_agent_likely():
    events = seq([4.2, 7.9, 3.1, 11.4, 5.6, 8.8], user_agent="python-httpx/0.27", header_names=SCRIPT,
                 followed_link=lambda i: i >= 2, canary_reused=lambda i: i == 6)
    p = classify_session(events)
    assert p.label == "llm_agent_likely", p
    assert p.confidence >= 0.6
    assert p.evidence[0].feature in {"followed_link_count", "canary_reuse"}


def test_fast_wide_sweep_is_scanner():
    events = seq([0.05] * 40, user_agent="Mozilla/5.0 (compatible; Nuclei)", header_names=SCRIPT)
    p = classify_session(events)
    assert p.label == "automated_scanner", p
    assert p.features["subsecond_gap_ratio"] > 0.9


def test_browser_paced_visit_is_human():
    events = seq([14, 3.5, 47, 9], user_agent="Mozilla/5.0 (Macintosh) Chrome/130", header_names=BROWSER,
                 paths=["/", "/login", "/", "/help", "/login"])
    p = classify_session(events)
    assert p.label == "human_likely", p


def test_regular_script_without_breadth_is_scripted():
    events = seq([2.0, 2.0, 2.0, 2.0, 2.0], user_agent="curl/8.5.0", header_names=SCRIPT, paths=["/health"] * 6)
    p = classify_session(events)
    assert p.label == "scripted_automation", p


def test_two_requests_are_inconclusive():
    p = classify_session(seq([3.0], user_agent="python-requests/2.31", header_names=SCRIPT))
    assert p.label == "inconclusive"
    assert any(e.supports == "inconclusive" for e in p.evidence)


def test_signature_alone_does_not_decide():
    # A spoofable T1 user agent on otherwise browser-like, human-paced traffic must not become "LLM agent".
    events = seq([20, 35, 12], user_agent="artex-pentest/1.0", header_names=BROWSER, best_tier="T1", paths=["/", "/a", "/", "/b"])
    p = classify_session(events)
    assert p.label != "llm_agent_likely", p

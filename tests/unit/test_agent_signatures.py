"""Unit tests: offensive AI-agent signature catalog, attribution, STIX rendering and SENTINEL agent rules."""

from agent_signatures import RequestContext, attribute, default_catalog
from agent_stix import catalog_to_stix, signature_pattern
from event_schema import DeceptionEvent, EventCategory, Severity
from sentinel import SentinelEngine

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Safari/537.36"
)


def _sig_by_value(value):
    return next(s for s in default_catalog().signatures if s.value == value)


def test_catalog_loads_with_provenance_and_no_agpl_rules():
    cat = default_catalog()
    stats = cat.stats()
    assert stats["total"] > 500
    assert stats["by_tier"]["T1"] > 100
    imported = [s for s in stats["sources"] if s["name"] != "decoyntra/harness-mining"]
    assert {s["license"].split()[0] for s in imported} == {"MIT"}  # upstream rule sets: MIT only, never the AGPL subset
    assert all("agpl" not in s.reference.lower() for s in cat.signatures if s.source != "decoyntra/harness-mining")
    # Mined fingerprints copy no rule text: each is a short literal linked to the file and commit it came from.
    assert all(len(s.value) <= 200 and "/blob/" in s.reference for s in cat.signatures if s.source == "decoyntra/harness-mining")


def test_benign_traffic_has_no_attribution_grade_hits():
    cat = default_catalog()
    for ua in (BROWSER_UA, "curl/8.5.0", "python-requests/2.31.0", "Go-http-client/1.1"):
        hits = cat.match(RequestContext(
            uri="/api/v1/products?page=2&sort=price",
            headers={"User-Agent": ua, "Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded"},
            body="q=shoes&size=42",
        ))
        assert not [h for h in hits if h.tier in {"T1", "T2"}], (ua, hits)


def test_framework_user_agent_is_attributed_from_t1_evidence():
    hits = default_catalog().match(RequestContext(uri="/", headers={"User-Agent": "artex-pentest/1.0"}))
    verdict = attribute(hits)
    assert verdict.is_known_agent
    assert verdict.best_tier == "T1"
    assert verdict.attributed_framework == "artex"
    assert verdict.confidence >= 0.95


def test_credential_canary_evidence_is_never_echoed():
    sig = _sig_by_value("Ptai-Canary-9!")
    hits = default_catalog().match(RequestContext(uri="/login", body="user=a&password=Ptai-Canary-9!"))
    hit = next(h for h in hits if h.signature_id == sig.id)
    assert hit.evidence == "[REDACTED]"
    assert "pentest-ai" in hit.frameworks


def test_sensor_reported_ids_are_resolved_from_own_catalog_only():
    cat = default_catalog()
    real = cat.signatures[0].id
    hits = cat.hits_for_ids([real, "FAKE-999", real])
    assert [h.signature_id for h in hits] == [real]


def test_stix_rendering_is_deterministic_and_valid_shape():
    cat = default_catalog()
    a = catalog_to_stix(cat, tiers={"T1"}, limit=50)
    b = catalog_to_stix(cat, tiers={"T1"}, limit=50)
    assert [o["id"] for o in a] == [o["id"] for o in b]
    indicators = [o for o in a if o["type"] == "indicator"]
    assert indicators and all(o["pattern"].startswith("[") for o in indicators)
    assert any(o["type"] == "tool" for o in a)
    ua_sig = _sig_by_value("artex-pentest/1.0")
    assert "User-Agent" in signature_pattern(ua_sig)


def _event(path="/", category=EventCategory.RECONNAISSANCE):
    return DeceptionEvent(tenant_id="t1", sensor_id="s1", asset_id="a1", session_id="sess-1",
                          event_action=f"http_get_{path}", event_category=category, severity=Severity.LOW,
                          redacted_payload={"method": "GET", "path": path})


def test_sentinel_agent_rule_t1_is_high_until_behaviour_corroborates():
    hits = default_catalog().match(RequestContext(uri="/", headers={"User-Agent": "artex-pentest/1.0"}))
    args = dict(agent_hits=[h.to_dict() for h in hits], agent_verdict=attribute(hits).to_dict())
    alone = SentinelEngine().evaluate_event(_event(), **args)
    assert alone.rule_id == "SENTINEL-AGENT-001" and "artex" in alone.title
    assert alone.severity == Severity.HIGH and alone.risk_score == 82
    agentic = {"label": "llm_agent_likely", "label_text": "LLM agent likely", "confidence": 0.8, "sample_size": 6, "evidence": []}
    corroborated = SentinelEngine().evaluate_event(_event(), behavior=agentic, **args)
    assert corroborated.severity == Severity.CRITICAL and corroborated.risk_score == 96


def test_sentinel_keeps_honeytoken_rule_and_enriches_with_lower_tier_hits():
    t2 = [s for s in default_catalog().signatures if s.tier == "T2" and s.field == "uri" and s.op == "contains"][0]
    hits = default_catalog().match(RequestContext(uri=f"/.env{t2.value}"))
    verdict = attribute(hits)
    assert verdict.best_tier == "T2"
    finding = SentinelEngine().evaluate_event(
        _event("/.env", EventCategory.HONEYTOKEN_TRIGGER), agent_hits=[h.to_dict() for h in hits],
        agent_verdict=verdict.to_dict())
    assert finding.rule_id == "SENTINEL-001"
    assert any(t2.id in fact for fact in finding.observed_facts)


def test_catalog_includes_fingerprints_mined_from_harness_source():
    from agent_signatures import default_catalog, load_harnesses

    catalog = default_catalog()
    mined = [s for s in catalog.signatures if s.source == "decoyntra/harness-mining"]
    assert len(mined) >= 50 and any(s.tier == "T1" for s in mined)
    assert all(s.reference.startswith("https://github.com/") and "/blob/" in s.reference for s in mined)
    hits = catalog.match(RequestContext(headers={"User-Agent": "zypheron-cli/1.0.2"}))
    assert attribute(hits).attributed_framework == "Zypheron"
    # General-purpose assistants are identified, never attributed as an attack framework.
    assert all(s.tier != "T1" for s in mined if s.framework in {"OpenClaw", "Hermes Agent", "oh-my-claudecode"})
    for ua in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
               "curl/8.4.0", "python-requests/2.32.3", "Go-http-client/1.1"):
        assert not [h for h in catalog.match(RequestContext(headers={"User-Agent": ua})) if h.tier == "T1"], ua
    index = load_harnesses()
    assert len(index["harnesses"]) >= 150
    assert sum(1 for h in index["harnesses"] if h["signatures"]) >= 70

"""Intelligent deception placement: risk scoring, coverage and greedy selection."""

from placement import plan

INV = [
    {"id": "gw", "key": "gw", "name": "Edge gateway", "kind": "web_app", "zone": "dmz", "criticality": "high",
     "internet_facing": True, "links": ["api"]},
    {"id": "api", "key": "api", "name": "Payments API", "kind": "api", "zone": "app", "criticality": "critical",
     "links": ["db"]},
    {"id": "db", "key": "db", "name": "Ledger DB", "kind": "database", "zone": "data", "criticality": "critical"},
    {"id": "wiki", "key": "wiki", "name": "Team wiki", "kind": "docs", "zone": "corp", "criticality": "low",
     "environment": "development"},
    {"id": "repo", "key": "acme/payments", "name": "acme/payments", "kind": "repository", "zone": "source-code",
     "criticality": "high"},
]


def test_empty_fabric_recommends_highest_risk_first_and_respects_budget():
    r = plan(INV, [], budget=3)
    assert r["coverage"]["before_pct"] == 0 and len(r["placements"]) == 3
    gains = [p["gain"] for p in r["placements"]]
    assert gains == sorted(gains, reverse=True)
    assert r["coverage"]["after_pct"] > r["coverage"]["before_pct"]
    first = r["placements"][0]
    assert first["asset_id"] in {"gw", "api"} and first["action"] == "deploy_lure"
    assert all(p["asset_id"] != "wiki" for p in r["placements"])  # low-value dev docs come last
    assert r == plan(INV, [], budget=3)  # deterministic


def test_upstream_lure_intercepts_downstream_assets():
    r = plan(INV, [], budget=1)
    p = r["placements"][0]
    assert set(p["covers"]) >= {p["asset_id"]}
    gw = plan(INV, [{"name": "edge lure", "template_id": "tpl-http-corp-portal", "zone": "dmz",
                     "lifecycle_status": "deployed", "tags": []}], budget=0)
    status = {a["id"]: a["status"] for a in gw["assets"]}
    assert status["gw"] == "covered" and status["api"] == "partial" and status["db"] == "partial" and status["wiki"] == "exposed"
    assert any("path to 2 high-value" in reason for a in gw["assets"] if a["id"] == "gw" for reason in a["reasons"])


def test_existing_lures_and_code_decoys_count_as_coverage():
    lures = [{"name": "api lure", "template_id": "tpl-rest-ledger-api", "zone": "elsewhere", "lifecycle_status": "deployed",
              "tags": ["covers:api"]},
             {"name": "draft", "template_id": "tpl-http-corp-portal", "zone": "dmz", "lifecycle_status": "draft", "tags": []}]
    r = plan(INV, lures, code_decoy_repos={"acme/payments"}, budget=5)
    status = {a["id"]: a["status"] for a in r["assets"]}
    assert status["api"] == "covered" and status["repo"] == "covered" and status["gw"] == "exposed"  # drafts don't count
    assert all(p["asset_id"] not in {"api", "repo"} for p in r["placements"])


def test_repository_gets_a_code_decoy_and_exposures_raise_risk():
    r = plan([INV[4]], [], budget=1)
    assert r["placements"][0]["action"] == "code_decoy" and r["placements"][0]["template_id"] is None
    base = plan(INV[:1], [], budget=0)["assets"][0]["risk"]
    hot = plan(INV[:1], [], exposures={"gw": {"open": 2, "kev": 1}}, agent_sessions_7d=0, budget=0)["assets"][0]
    assert hot["risk"] > base and any("CISA KEV" in x for x in hot["reasons"])
    agents = plan([{**INV[1], "internet_facing": True}], [], agent_sessions_7d=4, budget=0)["assets"][0]
    assert any("agents active" in x for x in agents["reasons"])

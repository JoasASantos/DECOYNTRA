"""Template Studio and Campaign Manager end to end: custom template lifecycle, lures pinned to versions, the runtime
serving rendered routes with declared events, and a campaign from wizard to final report."""

import os
import shutil

import pytest
from fastapi.testclient import TestClient
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry


def _register(client, name):
    r = client.post("/api/v1/auth/register", json={"tenant_name": name, "email": f"admin@{name.lower().replace(' ', '')}.io",
                                                   "password": "Templates!2026Secure", "full_name": "Admin"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user"]["tenant_id"]


def _custom_template(client, h):
    r = client.post("/api/v1/mirage/studio/templates", headers=h, json={"category": "synthetic_rest_api", "name": "Payroll API"})
    assert r.status_code == 201, r.text
    key = r.json()["template_id"]
    manifest = r.json()["draft"]["manifest"]
    manifest["endpoint_prefix"] = "/internal/payroll"
    manifest["routes"]["/v1/export"] = {"status": 403, "content_type": "application/json",
                                        "body": {"error": "scope_required", "service": "{{service_name}}"}, "event": "credential_access"}
    r = client.put(f"/api/v1/mirage/studio/templates/{key}/draft", headers=h, json={"manifest": manifest, "change_note": "export route"})
    assert r.status_code == 200 and r.json()["validation"]["ok"], r.text
    return key, manifest


def test_template_lifecycle_and_lure_pinning(test_client):
    client, Session = test_client
    h, tenant_id = _register(client, "Studio Corp")

    key, manifest = _custom_template(client, h)
    # Not published yet: not in the lure catalog and cannot be used.
    assert key not in {t["template_id"] for t in client.get("/api/v1/mirage/templates", headers=h).json()}
    assert client.post("/api/v1/mirage/assets", headers=h, json={"name": "Payroll", "template_id": key}).status_code == 409
    # Publishing needs a passing test of this exact draft.
    assert client.post(f"/api/v1/mirage/studio/templates/{key}/publish", headers=h).status_code == 409

    prev = client.post("/api/v1/mirage/studio/preview", headers=h,
                       json={"manifest": manifest, "route": "/v1/export", "params": {"service_name": "payroll-core"}}).json()
    assert prev["ok"] and prev["body"]["service"] == "payroll-core" and prev["event"] == "credential_access"

    test = client.post(f"/api/v1/mirage/studio/templates/{key}/test", headers=h, json={}).json()
    assert test["ok"], test
    pub = client.post(f"/api/v1/mirage/studio/templates/{key}/publish", headers=h)
    assert pub.status_code == 200 and pub.json()["published_version"] == 1

    cat = {t["template_id"]: t for t in client.get("/api/v1/mirage/templates", headers=h).json()}
    assert cat[key]["source"] == "custom" and cat[key]["asset_type"] == "api"

    bad = client.post("/api/v1/mirage/assets", headers=h, json={"name": "Payroll", "template_id": key,
                                                               "template_params": {"service_name": "x" * 200}})
    assert bad.status_code == 422
    lure = client.post("/api/v1/mirage/assets", headers=h, json={"name": "Payroll lure", "template_id": key,
                                                                "template_params": {"service_name": "payroll-core"}})
    assert lure.status_code == 201, lure.text
    lure = lure.json()
    assert lure["template_version"] == 1 and lure["endpoint_path"] == "/internal/payroll/payroll-lure"

    # The runtime serves the rendered routes and raises the declared event.
    from app.services import template_registry
    from app.db.session import set_tenant_rls_context
    from app.db.models import DeceptionAsset

    with Session() as db:
        set_tenant_rls_context(db, tenant_id)
        routes = template_registry.routes_for_asset(db.get(DeceptionAsset, lure["id"]))
    assert routes["/v1/export"]["body"]["service"] == "payroll-core"

    seen = []

    async def capture(event):
        seen.append(event)

    runtime_registry.custom_emitter = capture
    with TestClient(runtime_app) as rt:
        r = rt.post("/_internal/routes", headers={"X-Controller-Token": os.environ["CONTROLLER_TOKEN"]},
                    json={"asset_id": lure["id"], "tenant_id": tenant_id, "template_id": key,
                          "endpoint_path": lure["endpoint_path"], "routes": routes})
        assert r.status_code == 200
        served = rt.get("/internal/payroll/payroll-lure/v1/export")
        assert served.status_code == 403 and served.json()["service"] == "payroll-core"
    runtime_registry.custom_emitter = None
    runtime_registry.retire(lure["id"])
    assert seen and seen[-1].event_category.value == "credential_access" and seen[-1].severity.value == "high"

    # A new version leaves the lure on v1 until it is upgraded.
    manifest["routes"]["/v1/health"] = {"status": 200, "content_type": "application/json", "body": {"ok": True}}
    client.put(f"/api/v1/mirage/studio/templates/{key}/draft", headers=h, json={"manifest": manifest})
    detail = client.get(f"/api/v1/mirage/studio/templates/{key}", headers=h).json()
    assert detail["diff"]["added_routes"] == ["/v1/health"]
    assert client.post(f"/api/v1/mirage/studio/templates/{key}/test", headers=h, json={}).json()["ok"]
    assert client.post(f"/api/v1/mirage/studio/templates/{key}/publish", headers=h).json()["published_version"] == 2
    assets = {a["id"]: a for a in client.get("/api/v1/mirage/assets", headers=h).json()}
    assert assets[lure["id"]]["template_version"] == 1
    up = client.post(f"/api/v1/mirage/assets/{lure['id']}/upgrade-template", headers=h)
    assert up.status_code == 200 and up.json()["template_version"] == 2 and up.json()["template_params"]["service_name"] == "payroll-core"
    assert client.post(f"/api/v1/mirage/assets/{lure['id']}/upgrade-template", headers=h).status_code == 409

    # Rollback: restoring v1 opens a draft with v1's content.
    restored = client.post(f"/api/v1/mirage/studio/templates/{key}/versions/1/restore", headers=h).json()
    assert "/v1/health" not in restored["draft"]["manifest"]["routes"]
    # Archive hides it from the catalog; existing lures are untouched.
    client.post(f"/api/v1/mirage/studio/templates/{key}/archive", headers=h, json={"action": "archive"})
    assert key not in {t["template_id"] for t in client.get("/api/v1/mirage/templates", headers=h).json()}

    listing = client.get("/api/v1/mirage/studio/templates", headers=h).json()
    custom = next(t for t in listing["templates"] if t["template_id"] == key)
    assert custom["usage"]["lures"] == 1 and custom["status"] == "archived"


def test_template_rules_and_isolation(test_client):
    client, _ = test_client
    h, _ = _register(client, "Studio Rules")
    other, _ = _register(client, "Studio Other")

    # AI lures cannot be copied; static built-ins can.
    assert client.post("/api/v1/mirage/studio/templates", headers=h, json={"from_template": "tpl-mcp-agent-lure"}).status_code == 400
    dup = client.post("/api/v1/mirage/studio/templates", headers=h, json={"from_template": "tpl-http-corp-portal"})
    assert dup.status_code == 201 and dup.json()["draft"]["manifest"]["routes"]["/login"]["event"] == "credential_access"
    key = dup.json()["template_id"]

    # A secret in the draft is saved (work in progress) but cannot pass the test, so it can never be published.
    m = dup.json()["draft"]["manifest"]
    m["routes"]["/.env"]["body"] = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
    saved = client.put(f"/api/v1/mirage/studio/templates/{key}/draft", headers=h, json={"manifest": m}).json()
    assert not saved["validation"]["ok"]
    assert not client.post(f"/api/v1/mirage/studio/templates/{key}/test", headers=h, json={}).json()["ok"]
    assert client.post(f"/api/v1/mirage/studio/templates/{key}/publish", headers=h).status_code == 409

    # Another tenant cannot see or use it.
    assert client.get(f"/api/v1/mirage/studio/templates/{key}", headers=other).status_code == 404
    assert client.post("/api/v1/mirage/assets", headers=other, json={"name": "x lure", "template_id": key}).status_code == 404


def test_campaign_wizard_lifecycle_and_report(test_client):
    client, _ = test_client
    h, tenant_id = _register(client, "Campaign Corp")
    opts = client.get("/api/v1/mirage/campaigns/options", headers=h).json()
    assert {g["id"] for g in opts["goals"]} >= {"credential_access", "ai_agents"}

    bad = client.post("/api/v1/mirage/campaigns", headers=h, json={"name": "Bad", "objective": "x" * 10,
                                                                   "success_criteria": [{"metric": "made_up", "target": 1}]})
    assert bad.status_code == 422

    body = {
        "name": "Finance credential trap", "objective": "Detect credential theft in the finance zone", "goals": ["credential_access"],
        "scope": {"zones": ["finance", "dmz"]}, "owner": "SOC", "launch": False,
        "success_criteria": [{"metric": "sessions_detected", "target": 1}, {"metric": "false_positive_rate_pct", "target": 10},
                             {"metric": "zone_coverage_pct", "target": 100}],
        "lures": [{"template_id": "tpl-http-corp-portal", "name": "Finance SSO", "zone": "finance"}],
    }
    c = client.post("/api/v1/mirage/campaigns", headers=h, json=body)
    assert c.status_code == 201, c.text
    c = c.json()
    assert c["status"] == "draft" and c["summary"]["lures"] == 1 and c["summary"]["live_lures"] == 0

    act = client.post(f"/api/v1/mirage/campaigns/{c['id']}/activate", headers=h)
    assert act.status_code == 200 and act.json()["status"] == "active" and act.json()["launched_at"]
    detail = client.get(f"/api/v1/mirage/campaigns/{c['id']}", headers=h).json()
    lure = detail["lures"][0]
    assert lure["lifecycle_status"] == "deployed"

    # One hostile interaction through the ingestion path.
    probe = client.post(f"/api/v1/mirage/assets/{lure['id']}/benign-probe", headers=h)
    assert probe.status_code == 200
    report = client.get(f"/api/v1/mirage/campaigns/{c['id']}/report", headers=h).json()
    assert report["headline"]["sessions"] == 1 and report["headline"]["detections"] >= 1
    crit = {k["metric"]: k["status"] for k in report["criteria"]}
    assert crit["sessions_detected"] == "met"
    assert crit["false_positive_rate_pct"] == "unknown"  # nothing triaged: unknown, never 0
    assert crit["zone_coverage_pct"] == "not_met" and report["coverage"]["missing_zones"] == ["dmz"]
    # Below target while still running is "pending" (can still be reached), not a failure.
    fresh = client.post("/api/v1/mirage/campaigns", headers=h, json={
        "name": "Fresh", "objective": "Nothing observed yet", "success_criteria": [{"metric": "sessions_detected", "target": 5}]}).json()
    fresh_report = client.get(f"/api/v1/mirage/campaigns/{fresh['id']}/report", headers=h).json()
    assert fresh_report["criteria"][0]["status"] == "pending"
    closed = client.post(f"/api/v1/mirage/campaigns/{fresh['id']}/complete", headers=h, json={}).json()
    assert closed["report"]["criteria"][0]["status"] == "not_met"
    assert any("attributed" in l for l in report["limitations"])

    # Pause retires exactly the live lures; activate brings them back.
    assert client.post(f"/api/v1/mirage/campaigns/{c['id']}/pause", headers=h).json()["status"] == "paused"
    assets = {a["id"]: a for a in client.get("/api/v1/mirage/assets", headers=h).json()}
    assert assets[lure["id"]]["lifecycle_status"] == "retired"
    client.post(f"/api/v1/mirage/campaigns/{c['id']}/activate", headers=h)
    assets = {a["id"]: a for a in client.get("/api/v1/mirage/assets", headers=h).json()}
    assert assets[lure["id"]]["lifecycle_status"] == "deployed"

    done = client.post(f"/api/v1/mirage/campaigns/{c['id']}/complete", headers=h, json={"closing_note": "Moved to production"})
    assert done.status_code == 200 and done.json()["status"] == "completed" and done.json()["report"]["report"]["final"]
    assets = {a["id"]: a for a in client.get("/api/v1/mirage/assets", headers=h).json()}
    assert assets[lure["id"]]["lifecycle_status"] == "retired"
    # Closed record: frozen report, no edits.
    assert client.patch(f"/api/v1/mirage/campaigns/{c['id']}", headers=h, json={"name": "Renamed"}).status_code == 409
    frozen = client.get(f"/api/v1/mirage/campaigns/{c['id']}/report", headers=h).json()
    assert frozen["report"]["generated_at"] == done.json()["report"]["report"]["generated_at"]

    other, _ = _register(client, "Campaign Other")
    assert client.get(f"/api/v1/mirage/campaigns/{c['id']}", headers=other).status_code == 404


@pytest.mark.skipif(not (os.getenv("TYPST_BIN") or shutil.which("typst")), reason="typst not installed")
def test_campaign_pdf(test_client):
    client, _ = test_client
    h, _ = _register(client, "Campaign Pdf")
    c = client.post("/api/v1/mirage/campaigns", headers=h, json={
        "name": "PDF campaign", "objective": "Render the report", "success_criteria": [{"metric": "sessions_detected", "target": 1}],
        "lures": [{"template_id": "tpl-rest-ledger-api", "name": "Ledger"}]}).json()
    r = client.get(f"/api/v1/mirage/campaigns/{c['id']}/report?format=pdf", headers=h)
    assert r.status_code == 200, r.text
    assert r.content.startswith(b"%PDF")

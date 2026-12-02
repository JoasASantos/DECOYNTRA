"""E2E: raw-request agent fingerprinting at the sensor -> attributed SENTINEL alert -> live connectors -> TAXII server."""

import base64
import json
import os

import httpx
import pytest
from agent_signatures import default_catalog
from app.core.config import settings
from app.services import connector_dispatch
from fastapi.testclient import TestClient
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


class Recorder:
    """httpx MockTransport that plays Elastic, Splunk HEC, Entra ID + Logs Ingestion, MISP and TAXII."""

    def __init__(self):
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host, path = request.url.host, request.url.path
        if path.endswith("/_bulk"):
            n = len([ln for ln in request.content.decode().splitlines() if ln]) // 2
            return httpx.Response(200, json={"errors": False, "items": [{"create": {"status": 201}}] * n})
        if path == "/services/collector/event":
            return httpx.Response(200, json={"text": "Success", "code": 0})
        if host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if "/dataCollectionRules/" in path:
            return httpx.Response(204)
        if path == "/events/add":
            return httpx.Response(200, json={"Event": {"id": "1"}})
        if path == "/attributes/restSearch":
            return httpx.Response(200, json={"response": {"Attribute": [
                {"type": "ip-src", "value": "203.0.113.77", "event_id": "9", "comment": "c2"},
                {"type": "user-agent", "value": "EvilAgent/1.0", "event_id": "9"},
                {"type": "comment", "value": "ignored"},
            ]}})
        if path.endswith("/objects/") and request.method == "POST":
            n = len(json.loads(request.content)["objects"])
            return httpx.Response(202, json={"id": "s1", "status": "complete", "success_count": n,
                                             "failure_count": 0, "pending_count": 0})
        if path.endswith("/objects/"):
            return httpx.Response(200, json={"more": False, "objects": [
                {"type": "indicator", "name": "x", "confidence": 90, "pattern": "[domain-name:value = 'c2.evil.example']"},
            ]})
        return httpx.Response(200, json={"ok": True})

    def to(self, fragment):
        return [r for r in self.requests if fragment in str(r.url)]


@pytest.fixture()
def recorder(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(rec))
    monkeypatch.setattr(settings, "connector_dispatch_mode", "inline")
    return rec


def _bootstrap(client, email="soc@agentlab.io"):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Agent Lab", "email": email,
                                                     "password": "AgentLab!2026Secure", "full_name": "SOC Lead"})
    assert reg.status_code == 201
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tenant_id = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h,
                        json={"name": "Ledger API Lure", "template_id": "tpl-rest-ledger-api", "endpoint_path": "/decoy/ledger"})
    assert asset.status_code == 201
    asset_id = asset.json()["id"]
    assert client.post(f"{API}/mirage/assets/{asset_id}/deploy", headers=h).status_code == 200
    return h, tenant_id, asset_id


def _create(client, h, payload):
    resp = client.post(f"{API}/connectors", headers=h, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_sensor_fingerprints_raw_request_and_alert_fans_out_to_siems(test_client, recorder):
    client, _ = test_client
    h, tenant_id, asset_id = _bootstrap(client)

    elastic = _create(client, h, {"connector_type": "elastic", "name": "Elastic prod",
                                  "config": {"base_url": "https://elastic.example.com"},
                                  "secrets": {"api_key": "ELASTIC-KEY-NEVER-RETURNED"}})
    assert elastic["secrets_configured"] == ["api_key"]
    assert "ELASTIC-KEY-NEVER-RETURNED" not in json.dumps(client.get(f"{API}/connectors", headers=h).json())
    _create(client, h, {"connector_type": "splunk_hec", "name": "Splunk", "min_severity": "critical",
                        "config": {"base_url": "https://splunk.example.com:8088", "index": "deception"},
                        "secrets": {"token": "hec-token"}})
    _create(client, h, {"connector_type": "microsoft_sentinel", "name": "MS Sentinel",
                        "config": {"azure_tenant_id": "11111111-2222-3333-4444-555555555555",
                                   "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                                   "dce_endpoint": "https://decoyntra-dce.eastus-1.ingest.monitor.azure.com",
                                   "dcr_immutable_id": "dcr-" + "0" * 32},
                        "secrets": {"client_secret": "entra-secret"}})

    # Sensor sees the RAW request: framework UA + the framework's own canary password (erased by redaction).
    canary = next(s for s in default_catalog().signatures if s.value == "Ptai-Canary-9!")

    async def forward(event):
        resp = client.post(f"{API}/ingest/events", headers=SENSOR, json=event.model_dump(mode="json"))
        assert resp.status_code == 202, resp.text
        forward.last = resp.json()

    runtime_registry.custom_emitter = forward
    with TestClient(runtime_app) as rt:
        assert rt.post("/_internal/routes", headers={"X-Controller-Token": os.environ["CONTROLLER_TOKEN"]},
                       json={"asset_id": asset_id, "tenant_id": tenant_id, "template_id": "tpl-rest-ledger-api",
                             "endpoint_path": "/decoy/ledger"}).status_code == 200
        rt.post("/decoy/ledger/login", headers={"User-Agent": "artex-pentest/1.0", "X-Decoy-Session": "sess-agent-1"},
                data={"username": "admin", "password": "Ptai-Canary-9!"})
    runtime_registry.custom_emitter = None

    processing = forward.last["processing"]
    assert processing["agent_framework"] == "artex"
    assert {d["connector_id"] for d in processing["connector_dispatch"]}  # fan-out happened

    alerts = client.get(f"{API}/sentinel/alerts", headers=h).json()
    assert alerts[0]["rule_id"] == "SENTINEL-AGENT-001"
    assert alerts[0]["severity"] == "high"  # tool identified, behaviour not yet corroborated (single request)
    assert alerts[0]["agent_attribution"]["best_tier"] == "T1"

    events = client.get(f"{API}/telemetry/events", headers=h).json()
    hit_ids = {hit["signature_id"] for hit in events[0]["agent_signature_hits"]}
    assert canary.id in hit_ids  # only detectable pre-redaction, i.e. at the sensor
    assert "Ptai-Canary-9!" not in json.dumps(events)  # and the value itself never left the sensor

    bulk = recorder.to("elastic.example.com/logs-decoyntra.alerts-default/_bulk")
    assert len(bulk) == 1 and bulk[0].headers["authorization"] == "ApiKey ELASTIC-KEY-NEVER-RETURNED"
    doc = json.loads(bulk[0].content.decode().splitlines()[1])
    assert doc["decoyntra"]["agent_framework"] == "artex" and doc["user_agent"]["original"] == "artex-pentest/1.0"
    assert len(recorder.to("splunk.example.com")) == 0  # "high" is below this connector's critical threshold
    ingest = recorder.to("/dataCollectionRules/")
    assert len(ingest) == 1 and json.loads(ingest[0].content)[0]["AgentFramework"] == "artex"

    status = {c["name"]: c["last_status"] for c in client.get(f"{API}/connectors", headers=h).json()}
    assert status == {"Elastic prod": "ok", "Splunk": "never", "MS Sentinel": "ok"}

    summary = client.get(f"{API}/intel/agent-attribution/summary", headers=h).json()
    assert summary["frameworks"][0]["framework"] == "artex"


def test_spoofed_sensor_signature_ids_are_dropped(test_client, recorder):
    client, _ = test_client
    h, tenant_id, asset_id = _bootstrap(client, "spoof@agentlab.io")
    resp = client.post(f"{API}/ingest/events", headers=SENSOR, json={
        "tenant_id": tenant_id, "sensor_id": "s1", "asset_id": asset_id, "session_id": "sess-x",
        "event_action": "http_get_/", "redacted_payload": {"method": "GET", "path": "/"},
        "source_metadata": {"user_agent": "Mozilla/5.0"}, "signature_hits": ["NOT-A-REAL-RULE"],
    })
    assert resp.status_code == 202
    assert resp.json()["processing"]["agent_framework"] is None
    bad = client.post(f"{API}/ingest/events", headers=SENSOR, json={
        "tenant_id": tenant_id, "sensor_id": "s1", "asset_id": asset_id, "session_id": "sess-y",
        "event_action": "x", "signature_hits": ["<script>"]})
    assert bad.status_code == 422


def test_connector_validation_ssrf_and_rbac(test_client, recorder):
    client, _ = test_client
    h, _, _ = _bootstrap(client, "rbac@agentlab.io")
    for url in ("http://elastic.example.com", "https://169.254.169.254", "https://localhost:9200", "https://10.0.0.5"):
        r = client.post(f"{API}/connectors", headers=h, json={"connector_type": "elastic", "name": "ssrf",
                                                               "config": {"base_url": url}, "secrets": {"api_key": "k"}})
        assert r.status_code == 400, url
    r = client.post(f"{API}/connectors", headers=h, json={"connector_type": "microsoft_sentinel", "name": "bad",
                                                           "config": {"azure_tenant_id": "t", "client_id": "nope",
                                                                      "dce_endpoint": "https://x.example.com",
                                                                      "dcr_immutable_id": "dcr-1"},
                                                           "secrets": {"client_secret": "s"}})
    assert r.status_code == 400
    assert client.post(f"{API}/connectors", headers=h, json={"connector_type": "nope", "name": "nope"}).status_code == 400
    assert client.get(f"{API}/connectors/types", headers=h).json()["misp"]["capabilities"] == [
        "alerts", "pull_indicators", "push_indicators"]


def test_misp_and_taxii_client_push_pull(test_client, recorder):
    client, _ = test_client
    h, _, _ = _bootstrap(client, "ti@agentlab.io")
    misp = _create(client, h, {"connector_type": "misp", "name": "MISP", "forward_alerts": False,
                               "config": {"base_url": "https://misp.example.com", "pull_tags": ["tlp:amber"]},
                               "secrets": {"auth_key": "misp-key"}})
    pushed = client.post(f"{API}/connectors/{misp['id']}/push-indicators", headers=h,
                         json={"scope": "agent_catalog", "tiers": ["T1"], "limit": 100}).json()
    assert pushed["ok"] and pushed["sent"] > 0
    event = json.loads(recorder.to("misp.example.com/events/add")[0].content)["Event"]
    assert {a["type"] for a in event["Attribute"]} <= {"ip-src", "user-agent", "domain", "url", "uri", "text"}
    assert any(a["type"] == "user-agent" for a in event["Attribute"])
    assert recorder.to("misp.example.com/events/add")[0].headers["authorization"] == "misp-key"

    pulled = client.post(f"{API}/connectors/{misp['id']}/pull-indicators", headers=h).json()
    assert pulled["ok"] and pulled["imported"] == 2
    again = client.post(f"{API}/connectors/{misp['id']}/pull-indicators", headers=h).json()
    assert again["imported"] == 0  # deduplicated

    taxii = _create(client, h, {"connector_type": "taxii_client", "name": "OpenCTI",
                                "config": {"api_root_url": "https://opencti.example.com/taxii2/root/",
                                           "collection_id": "decoyntra-in", "username": "svc"},
                                "secrets": {"password": "pw"}})
    pushed = client.post(f"{API}/connectors/{taxii['id']}/push-indicators", headers=h,
                         json={"scope": "tenant"}).json()
    assert pushed["ok"] and "success=" in pushed["detail"]
    post = [r for r in recorder.to("opencti.example.com") if r.method == "POST"][0]
    assert post.headers["content-type"].startswith("application/taxii+json")
    assert post.headers["authorization"].startswith("Basic ")
    pulled = client.post(f"{API}/connectors/{taxii['id']}/pull-indicators", headers=h).json()
    assert pulled["imported"] == 1

    # Import a slice of the offensive-agent catalog into the HUNT store too
    imported = client.post(f"{API}/intel/agent-indicators/import", headers=h,
                           json={"types": ["user_agent"], "min_confidence": "high"}).json()
    assert imported["imported"] > 10


def test_taxii_server_serves_catalog_and_tenant_indicators(test_client, recorder):
    client, _ = test_client
    h, tenant_id, _ = _bootstrap(client, "taxii@agentlab.io")
    srv = _create(client, h, {"connector_type": "taxii_server", "name": "TAXII for Sentinel TI"})
    password = srv["taxii"]["password"]
    basic = {"Authorization": "Basic " + base64.b64encode(f"{tenant_id}:{password}".encode()).decode()}

    assert client.get("/taxii2/").status_code == 401
    wrong = {"Authorization": "Basic " + base64.b64encode(f"{tenant_id}:dctx_wrong".encode()).decode()}
    assert client.get("/taxii2/", headers=wrong).status_code == 401

    disc = client.get("/taxii2/", headers=basic)
    assert disc.status_code == 200 and disc.headers["content-type"].startswith("application/taxii+json")
    cols = client.get("/taxii2/api/collections/", headers=basic).json()["collections"]
    assert {c["alias"] for c in cols} == {"agent-signatures", "tenant-indicators"}

    page = client.get("/taxii2/api/collections/agent-signatures/objects/?limit=50&match[type]=indicator",
                      headers=basic).json()
    assert page["more"] is True and len(page["objects"]) == 50
    assert all(o["type"] == "indicator" for o in page["objects"])
    page2 = client.get(f"/taxii2/api/collections/agent-signatures/objects/?limit=50&match[type]=indicator&next={page['next']}",
                       headers=basic).json()
    assert page2["objects"][0]["id"] not in {o["id"] for o in page["objects"]}

    client.post(f"{API}/intel/agent-indicators/import", headers=h, json={"types": ["ipv4"], "min_confidence": "low"})
    tenant_objs = client.get("/taxii2/api/collections/tenant-indicators/objects/", headers=basic).json()["objects"]
    assert tenant_objs and all("ipv4-addr" in o["pattern"] for o in tenant_objs)

    rotated = client.post(f"{API}/connectors/{srv['id']}/rotate-token", headers=h).json()
    assert client.get("/taxii2/", headers=basic).status_code == 401
    fresh = {"Authorization": "Basic " + base64.b64encode(f"{tenant_id}:{rotated['password']}".encode()).decode()}
    assert client.get("/taxii2/", headers=fresh).status_code == 200


def test_harness_index_coverage_endpoint(test_client):
    client, _ = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Harness Lab", "email": "harness@lab.io",
                                                     "password": "HarnessLab!2026x", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    d = client.get(f"{API}/intel/harnesses", headers=h).json()
    assert d["total"] >= 150 and 0 < d["covered"] <= d["total"] and d["seen_in_attacks"] >= 10
    artex = next(x for x in d["harnesses"] if x["name"] == "ARTEX")
    assert artex["signatures"] > 0 and artex["evidence"] == "confirmed"

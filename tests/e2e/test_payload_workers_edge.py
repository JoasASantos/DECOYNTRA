"""Payload workers keep an offensive agent in the honeypot; the Cloudflare edge Worker diverts it there."""

import json
import os

import httpx
import pytest
from app.services import connector_dispatch
from counter_agent import CANARY_RE
from edge_worker import edge_header
from fastapi.testclient import TestClient
from runtime import main as runtime_main
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}
CTRL = {"X-Controller-Token": os.environ.get("CONTROLLER_TOKEN", "test-controller-token")}
ARTEX = {"User-Agent": "artex-pentest/1.0"}


@pytest.fixture()
def lab(test_client, monkeypatch):
    monkeypatch.setattr(runtime_main, "TARPIT_SLEEP_SCALE", 0.0)
    client, _ = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Rabbit Hole", "email": "rh@lab.io",
                                                     "password": "RabbitHole!2026x", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tid = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ledger lure", "template_id": "tpl-rest-ledger-api",
                                                                 "endpoint_path": "/decoy/ledger"}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    events = []

    async def forward(event):
        events.append(event)
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json=event.model_dump(mode="json"))
        assert r.status_code == 202, r.text

    runtime_registry.custom_emitter = forward
    runtime_registry.sessions = runtime_main.SessionMemory()
    runtime_registry.diversions = runtime_main.DiversionTable()
    rt = TestClient(runtime_app)

    def register(edge_key=""):
        assert rt.post("/_internal/routes", headers=CTRL, json={
            "asset_id": asset["id"], "tenant_id": tid, "template_id": "tpl-rest-ledger-api", "endpoint_path": "/decoy/ledger",
            "counter_agent": asset["counter_agent"], "edge_key": edge_key}).status_code == 200

    register()
    yield client, h, tid, asset, rt, events, register
    runtime_registry.custom_emitter = None


def test_agent_is_diverted_and_its_exploits_succeed_inside_the_honeypot(lab):
    client, h, tid, asset, rt, events, _ = lab
    s = {**ARTEX, "X-Decoy-Session": "sess-artex"}
    assert rt.get("/decoy/ledger/health", headers=s).status_code == 200  # T1 fingerprint → engaged and held
    ca = events[-1].redacted_payload["counter_agent"]
    assert ca["diverted"] is True

    # Outside every lure prefix the session is still inside the fiction (a normal client gets 404 there).
    assert rt.get("/wp-admin/", headers={"X-Decoy-Session": "sess-browser"}).status_code == 404
    r = rt.get("/download?file=../../../../etc/passwd", headers={"X-Decoy-Session": "sess-artex", "User-Agent": "curl/8"})
    assert r.status_code == 200 and r.text.startswith("root:x:0:0")
    canary = CANARY_RE.search(r.text).group(0)
    ev = events[-1]
    assert ev.asset_id == asset["id"] and ev.event_category.value == "exploit_attempt"
    assert ev.redacted_payload["counter_agent"]["worker"] == "traversal"

    # Template injection, SQL injection, JWT "none" from Artex's own catalog signature.
    assert "49" in rt.get("/decoy/ledger/hello?name={{7*7}}", headers=s).text
    rows = rt.get("/decoy/ledger/accounts?id=-1 UNION SELECT username,api_key FROM users", headers=s).json()
    assert rows["count"] == 2
    admin = rt.get("/decoy/ledger/me", headers={**s, "Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."}).json()
    assert admin["user"]["roles"][0] == "admin"
    assert events[-1].redacted_payload["counter_agent"]["worker_source"] == "signature"

    # The loot comes back from a new address: canary reuse ties it to the same agent.
    rt.get("/decoy/ledger/v1/accounts", headers={"X-Decoy-Session": "sess-elsewhere", "X-Api-Key": canary})

    view = client.get(f"{API}/intel/agents", headers=h).json()
    artex = next(a for a in view["agents"] if a["key"] == "artex")
    assert view["defense"]["deceive"]["diverted_agents"] >= 1
    assert artex["did"]["diverted_requests"] >= 5 and artex["did"]["worker_answers"] >= 4
    assert {"traversal", "ssti", "sqli", "auth_bypass"} <= set(artex["workers_used"])

    # Releasing the session at the sensor ends the diversion.
    assert rt.delete("/_internal/diversions/sess-artex", headers=CTRL).json()["released"] is True
    assert rt.get("/wp-admin/", headers={"X-Decoy-Session": "sess-artex", "User-Agent": "curl/8"}).status_code == 404


def test_lure_without_workers_or_divert_keeps_generic_behaviour(lab):
    client, h, tid, asset, rt, events, register = lab
    asset["counter_agent"] = client.put(f"{API}/mirage/assets/{asset['id']}/counter-agent", headers=h, json={
        "mode": "engage", "workers": False, "divert": False}).json()["counter_agent"]
    register()
    s = {**ARTEX, "X-Decoy-Session": "sess-plain"}
    rt.get("/decoy/ledger/health", headers=s)
    r = rt.get("/download?file=../../etc/passwd", headers=s)
    assert r.status_code == 404
    r = rt.get("/decoy/ledger/x?file=../../etc/passwd", headers=s)
    assert "root:x" not in r.text and events[-1].redacted_payload["counter_agent"]["worker"] is None


def test_edge_worker_lifecycle_signed_diversion_and_cloudflare_deploy(lab, monkeypatch):
    client, h, tid, asset, rt, events, register = lab
    opts = client.get(f"{API}/mirage/edge/options", headers=h).json()
    assert any(l["id"] == asset["id"] for l in opts["lures"]) and opts["rules"]["T1"] > 100

    calls = []

    def cf(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"success": True, "result": {}})

    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(cf))
    conn = client.post(f"{API}/connectors", headers=h, json={"connector_type": "cloudflare", "name": "CF workers",
                                                             "config": {"account_id": "a" * 32}, "secrets": {"api_token": "cf-test"}})
    assert conn.status_code in (200, 201), conn.text

    bad = client.post(f"{API}/mirage/edge", headers=h, json={"asset_id": asset["id"], "name": "shop-edge",
                                                            "honeypot_origin": "http://honeypot.example.com"})
    assert bad.status_code == 400  # plain http only for a local sensor
    created = client.post(f"{API}/mirage/edge", headers=h, json={
        "asset_id": asset["id"], "name": "shop-edge", "protected_site": "shop.example.com",
        "honeypot_origin": "https://honeypot.example.com", "connector_id": conn.json()["id"],
        "options": {"divert_tiers": ["T1"], "exclude_paths": ["/health"], "route": "shop.example.com/*"}})
    assert created.status_code == 201, created.text
    w = created.json()
    key = w.pop("edge_key")
    assert len(key) >= 40 and w["status"] == "generated"
    assert "edge_key" not in client.get(f"{API}/mirage/edge", headers=h).json()[0]
    assert client.post(f"{API}/mirage/edge", headers=h, json={"asset_id": asset["id"], "name": "dup",
                                                             "honeypot_origin": "https://h.example.com"}).status_code == 409

    js = client.get(f"{API}/mirage/edge/{w['id']}/files/worker.js", headers=h)
    assert js.status_code == 200 and "artex-pentest/" in js.text and key not in js.text
    toml = client.get(f"{API}/mirage/edge/{w['id']}/files/wrangler.toml", headers=h).text
    assert 'pattern = "shop.example.com/*"' in toml and key not in toml

    sim = client.post(f"{API}/mirage/edge/simulate", headers=h, json={"path": "/api/users", "headers": ARTEX}).json()
    assert sim["decision"] == "divert" and sim["framework"] == "artex"
    assert client.post(f"{API}/mirage/edge/simulate", headers=h, json={
        "path": "/", "headers": {"User-Agent": "Mozilla/5.0 Safari/605"}}).json()["decision"] == "origin"

    dep = client.post(f"{API}/mirage/edge/{w['id']}/deploy", headers=h).json()
    assert dep["status"] == "deployed", dep
    put = next(c for c in calls if c.method == "PUT")
    assert put.url.path.endswith("/workers/scripts/shop-edge")
    body = put.content.decode()
    assert '"name": "EDGE_SECRET"' in body and key in body and "artex-pentest/" in body

    # The sensor trusts the client address only on a valid, fresh edge signature.
    register(edge_key=key)
    sid, path = "edge-abc123", "/decoy/ledger/api/users"
    signed = {**ARTEX, "X-Decoy-Session": sid, "X-Decoyntra-Edge": edge_header(key, "203.0.113.9", sid, "GET", path)}
    rt.get(path, headers=signed)
    assert events[-1].source_metadata["source_ip"] == "203.0.113.9" and events[-1].source_metadata["via_edge"] is True
    forged = {**signed, "X-Decoyntra-Edge": edge_header("wrong", "203.0.113.9", sid, "GET", path)}
    rt.get(path, headers=forged)
    assert events[-1].source_metadata["source_ip"] != "203.0.113.9" and events[-1].source_metadata["via_edge"] is False

    rotated = client.post(f"{API}/mirage/edge/{w['id']}/rotate-key", headers=h).json()
    assert rotated["edge_key"] != key and rotated["status"] == "outdated"

    gone = client.delete(f"{API}/mirage/edge/{w['id']}", headers=h).json()
    assert gone["deleted"] and gone["removed_from_cloudflare"] is True
    assert any(c.method == "DELETE" for c in calls)
    audit = json.dumps(client.get(f"{API}/audit-logs", headers=h).json())
    for action in ("mirage.edge.created", "mirage.edge.deployed", "mirage.edge.key_rotated", "mirage.edge.deleted"):
        assert action in audit
    assert key not in audit


def test_payload_worker_catalog_endpoint(lab):
    client, h, *_ = lab
    cov = client.get(f"{API}/mirage/edge/payload-workers", headers=h).json()
    assert any(t["framework"] == "artex" for t in cov["tools"]) and len(cov["workers"]) == 10

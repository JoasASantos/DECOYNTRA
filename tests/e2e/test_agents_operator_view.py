"""Operator view of offensive agents: what they tried, what DECOYNTRA did, containment through enforcement."""

import json
from uuid import uuid4

import httpx
from app.services import connector_dispatch

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


def _setup(client):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Ops View", "email": f"{uuid4().hex[:8]}@ops.io",
                                                     "password": "OpsView!2026xxx", "full_name": "SOC Operator"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    lure = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ops lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    for i, (ip, path) in enumerate([("203.0.113.10", "/admin"), ("203.0.113.10", "/.env"), ("198.51.100.77", "/internal/keys")]):
        client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": lure["id"], "session_id": f"artex-{i % 2}", "event_action": "x",
            "idempotency_key": f"o-{uuid4()}", "redacted_payload": {"method": "GET", "path": path,
                                                                    "counter_agent": {"engaged": True, "delay_ms": 1500, "maze_page": True}},
            "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": ip}})
    return h


def test_agents_view_explains_activity_and_containment_blocks_its_addresses(test_client, monkeypatch):
    client, _ = test_client
    pushed = []

    def cf(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            pushed.extend(item["ip"] for item in json.loads(request.content))
            return httpx.Response(200, json={"success": True, "result": {"operation_id": "op1"}})
        return httpx.Response(200, json={"success": True, "result": {"kind": "ip", "name": "blocked", "num_items": 0}})

    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(cf))
    h = _setup(client)
    view = client.get(f"{API}/intel/agents", headers=h).json()
    artex = next(a for a in view["agents"] if a["key"] == "artex")
    assert artex["attributed"] and artex["sessions"] == 2 and artex["addresses"] == ["198.51.100.77", "203.0.113.10"]
    assert "Reconnaissance" in artex["tried"] and artex["did"]["time_burned_s"] == 4.5 and artex["status"] == "active"
    assert view["defense"]["detect"]["agents"] >= 1 and view["defense"]["deceive"]["fiction_pct"] == 100

    slack = client.post(f"{API}/connectors", headers=h, json={"connector_type": "slack", "name": "Chat", "config": {},
                                                              "secrets": {"webhook_url": "https://hooks.slack.com/services/T0/B0/x"}}).json()
    cfc = client.post(f"{API}/connectors", headers=h, json={"connector_type": "cloudflare", "name": "Edge",
                                                            "config": {"account_id": "a" * 32, "list_id": "b" * 32},
                                                            "secrets": {"api_token": "cf-test"}}).json()
    r = client.post(f"{API}/intel/agents/artex/contain", headers=h, json={"connector_ids": [cfc["id"], slack["id"]]}).json()
    assert r["ok"] and sorted(pushed) == ["198.51.100.77", "203.0.113.10"]
    assert next(x for x in r["results"] if x["connector_id"] == slack["id"])["ok"] is False  # chat cannot enforce
    after = next(a for a in client.get(f"{API}/intel/agents", headers=h).json()["agents"] if a["key"] == "artex")
    assert after["status"] == "contained" and "Contained at the edge" in after["advice"]
    assert client.get(f"{API}/intel/agents", headers=h).json()["defense"]["contain"]["addresses_blocked"] == 2
    assert client.post(f"{API}/intel/agents/nobody/contain", headers=h, json={"connector_ids": [cfc["id"]]}).status_code == 404

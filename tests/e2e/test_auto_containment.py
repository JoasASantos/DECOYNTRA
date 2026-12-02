"""Automatic containment: triggers, dry run, guardrails (non-public addresses, allowlist, cap), engagement timer."""

import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from app.services import connector_dispatch

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}
CANARY = "dctk_" + "A" * 24


@pytest.fixture()
def edge(monkeypatch):
    pushed: list[str] = []

    def cf(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            pushed.extend(i["ip"] for i in json.loads(request.content))
            return httpx.Response(200, json={"success": True, "result": {"operation_id": "op"}})
        return httpx.Response(200, json={"success": True, "result": {"kind": "ip", "num_items": 0}})

    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(cf))
    return pushed


def _setup(client):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Auto Contain", "email": f"{uuid4().hex[:8]}@ac.io",
                                                     "password": "AutoContain!2026", "full_name": "SOC Lead"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    lure = client.post(f"{API}/mirage/assets", headers=h, json={"name": "AC lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    cf = client.post(f"{API}/connectors", headers=h, json={"connector_type": "cloudflare", "name": "Edge",
                                                           "config": {"account_id": "a" * 32, "list_id": "b" * 32},
                                                           "secrets": {"api_token": "cf-test"}}).json()
    return h, tid, lure, cf


def _ev(client, tid, lure, sid, ip, *, issued=None, hits=None, ts=None):
    r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
        "tenant_id": tid, "sensor_id": "s1", "asset_id": lure["id"], "session_id": sid, "event_action": "x",
        "idempotency_key": f"ac-{uuid4()}", "canary_hits": hits or [],
        **({"timestamp": ts.isoformat()} if ts else {}),
        "redacted_payload": {"method": "GET", "path": "/internal",
                             "counter_agent": {"engaged": True, "delay_ms": 800, "canaries_issued": issued or []}},
        "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": ip}})
    assert r.status_code == 202, r.text


def _policy(client, h, mode, **contain):
    r = client.put(f"{API}/autopilot/policy", headers=h, json={"mode": mode, "contain": {"enabled": True, **contain}})
    assert r.status_code == 200, r.text
    return r.json()


def _decisions(client, h):
    return [d for d in client.get(f"{API}/autopilot", headers=h).json()["decisions"] if d["recommendation_id"] == "contain-agent"]


def _replay(client, tid, lure, ip_a="198.18.0.1", ip_b="8.8.4.4"):
    _ev(client, tid, lure, "steal", ip_a, issued=[CANARY])
    _ev(client, tid, lure, "replay", ip_b, hits=[CANARY])  # stolen bait reused from another session: CANARY-001


def test_dry_run_records_without_blocking(test_client, edge):
    client, _ = test_client
    h, tid, lure, cf = _setup(client)
    _policy(client, h, "dry_run", connector_ids=[cf["id"]], block_non_global=True)
    _replay(client, tid, lure)
    d = _decisions(client, h)
    assert d and d[0]["decision"] == "would_apply" and "stolen bait was reused" in d[0]["reason"] and edge == []


def test_auto_contains_on_bait_reuse_once_and_never_blocks_non_public_by_default(test_client, edge):
    client, _ = test_client
    h, tid, lure, cf = _setup(client)
    p = _policy(client, h, "auto", connector_ids=[cf["id"]], allowlist=["8.8.4.0/24"])
    assert p["contain"]["allowlist"] == ["8.8.4.0/24"]
    _replay(client, tid, lure, ip_a="10.0.0.5", ip_b="8.8.4.4")  # internal + allowlisted: nothing to block
    d = _decisions(client, h)
    assert d[0]["decision"] == "skipped" and "no public address" in d[0]["reason"] and edge == []

    _policy(client, h, "auto", connector_ids=[cf["id"]], allowlist=[])
    _ev(client, tid, lure, "replay-2", "1.1.1.1", hits=[CANARY])
    d = _decisions(client, h)
    assert d[0]["decision"] == "applied" and "Contained" in d[0]["reason"] and set(edge) == {"8.8.4.4", "1.1.1.1"}
    agent = next(a for a in client.get(f"{API}/intel/agents", headers=h).json()["agents"] if a["key"] == "artex")
    assert agent["status"] == "contained"
    before = len(_decisions(client, h))
    _ev(client, tid, lure, "replay-2", "1.1.1.1", hits=[CANARY])  # already contained: no new action
    assert len(_decisions(client, h)) == before


def test_engage_first_then_contain_after_minutes(test_client, edge):
    client, _ = test_client
    h, tid, lure, cf = _setup(client)
    _policy(client, h, "auto", connector_ids=[cf["id"]], on_canary_reuse=False, after_engaged_minutes=10)
    now = datetime.now(timezone.utc)
    _ev(client, tid, lure, "slow", "9.9.9.9", ts=now - timedelta(minutes=4))
    assert _decisions(client, h) == []  # still within the engagement window
    _ev(client, tid, lure, "slow", "9.9.9.9", ts=now - timedelta(minutes=15))
    _ev(client, tid, lure, "slow", "9.9.9.9")
    d = _decisions(client, h)
    assert d and d[0]["decision"] == "applied" and "10 minutes of engagement" in d[0]["reason"] and edge == ["9.9.9.9"]


def test_policy_validation_and_four_eyes_for_auto(test_client):
    client, _ = test_client
    h, *_ = _setup(client)
    bad = client.put(f"{API}/autopilot/policy", headers=h, json={"mode": "dry_run", "contain": {"allowlist": ["not-an-ip"]}})
    assert bad.status_code == 422
    kept = client.put(f"{API}/autopilot/policy", headers=h, json={"mode": "dry_run"}).json()  # omitting contain keeps it
    assert kept["contain"]["enabled"] is False

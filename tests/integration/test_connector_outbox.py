"""Durable connector outbox: SIEM outages are retried with backoff, dead-lettered, re-queued, and never double-sent."""

import asyncio
import json
from datetime import timedelta

import httpx
import pytest
from app.core.config import settings
from app.db.models import ConnectorDelivery
from app.services import connector_dispatch
from sqlalchemy import update

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


class FlakySplunk:
    def __init__(self):
        self.up = False
        self.calls = 0
        self.events_received = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        if not self.up:
            return httpx.Response(503, text="HEC is unavailable")
        self.events_received += len([ln for ln in request.content.decode().splitlines() if ln])
        return httpx.Response(200, json={"text": "Success", "code": 0})


@pytest.fixture()
def splunk(monkeypatch):
    s = FlakySplunk()
    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(s))
    monkeypatch.setattr(settings, "connector_dispatch_mode", "inline")
    return s


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Outbox Lab", "email": email,
                                                     "password": "OutboxLab!2026x", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tenant_id = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    conn = client.post(f"{API}/connectors", headers=h, json={
        "connector_type": "splunk_hec", "name": "Splunk", "min_severity": "high",
        "config": {"base_url": "https://splunk.example.com:8088"}, "secrets": {"token": "hec"}}).json()
    return h, tenant_id, asset["id"], conn["id"]


def _attack(client, tenant_id, asset_id, session="sess-1"):
    r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
        "tenant_id": tenant_id, "sensor_id": "s1", "asset_id": asset_id, "session_id": session,
        "event_action": "http_get_/", "redacted_payload": {"method": "GET", "path": "/"},
        "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "203.0.113.9"}})
    assert r.status_code == 202, r.text
    return r.json()["processing"]


def _make_due(session_factory):
    with session_factory() as db:
        db.execute(update(ConnectorDelivery).values(next_attempt_at=connector_dispatch.utcnow() - timedelta(seconds=1)))
        db.commit()


def _deliveries(client, h, cid, status=None):
    q = f"?status={status}" if status else ""
    return client.get(f"{API}/connectors/{cid}/deliveries{q}", headers=h).json()


def test_outage_is_retried_then_delivered_in_one_batch(test_client, splunk):
    client, Session = test_client
    h, tenant_id, asset_id, cid = _setup(client, "outbox1@lab.io")

    _attack(client, tenant_id, asset_id, "sess-a")
    _attack(client, tenant_id, asset_id, "sess-b")
    out = _deliveries(client, h, cid)
    assert out["counts"]["pending"] == 2 and out["counts"]["delivered"] == 0
    assert all(i["attempts"] == 1 and "503" in i["last_error"] for i in out["items"])
    conn = client.get(f"{API}/connectors", headers=h).json()[0]
    assert conn["last_status"] == "error" and conn["queue"]["pending"] == 2

    # Not due yet: a poller pass sends nothing.
    calls = splunk.calls
    with Session() as db:
        asyncio.run(connector_dispatch.process_due(db.get_bind()))
    assert splunk.calls == calls

    splunk.up = True
    _make_due(Session)
    with Session() as db:
        totals = asyncio.run(connector_dispatch.process_due(db.get_bind()))
    assert totals["delivered"] == 2
    assert splunk.events_received == 2 and splunk.calls == calls + 1  # one batched HEC call
    assert _deliveries(client, h, cid)["counts"] == {"pending": 0, "delivered": 2, "dead": 0}
    assert client.get(f"{API}/connectors", headers=h).json()[0]["last_status"] == "ok"


def test_dead_letter_after_max_attempts_and_manual_requeue(test_client, splunk, monkeypatch):
    client, Session = test_client
    monkeypatch.setattr(settings, "connector_max_attempts", 3)
    h, tenant_id, asset_id, cid = _setup(client, "outbox2@lab.io")
    _attack(client, tenant_id, asset_id)
    for _ in range(2):
        _make_due(Session)
        with Session() as db:
            asyncio.run(connector_dispatch.process_due(db.get_bind()))
    dead = _deliveries(client, h, cid, "dead")
    assert dead["counts"]["dead"] == 1 and dead["items"][0]["attempts"] == 3

    splunk.up = True
    res = client.post(f"{API}/connectors/{cid}/deliveries/retry", headers=h).json()
    assert res["requeued"] == 1 and res["delivered"] == 1
    assert _deliveries(client, h, cid)["counts"]["delivered"] == 1


def test_disabled_connector_pauses_without_burning_attempts(test_client, splunk):
    client, Session = test_client
    h, tenant_id, asset_id, cid = _setup(client, "outbox3@lab.io")
    _attack(client, tenant_id, asset_id)
    client.patch(f"{API}/connectors/{cid}", headers=h, json={"enabled": False})
    for _ in range(3):
        _make_due(Session)
        with Session() as db:
            asyncio.run(connector_dispatch.process_due(db.get_bind()))
    item = _deliveries(client, h, cid)["items"][0]
    assert item["status"] == "pending" and item["attempts"] == 1


def test_claim_lease_prevents_double_send(test_client, splunk):
    client, Session = test_client
    h, tenant_id, asset_id, cid = _setup(client, "outbox4@lab.io")
    _attack(client, tenant_id, asset_id)
    _make_due(Session)
    now = connector_dispatch.utcnow()
    with Session() as a, Session() as b:
        first = connector_dispatch._claim(a, tenant_id, cid, now)
        second = connector_dispatch._claim(b, tenant_id, cid, now)
    assert len(first) == 1 and second == []


def test_backoff_grows_and_is_capped():
    d1, d3, d20 = (connector_dispatch.backoff_delay(n).total_seconds() for n in (1, 3, 20))
    assert 24 <= d1 <= 36 and 96 <= d3 <= 144 and d20 <= 3600 * 1.2


def test_alert_payload_is_preserved_for_retry(test_client, splunk):
    client, Session = test_client
    h, tenant_id, asset_id, cid = _setup(client, "outbox5@lab.io")
    proc = _attack(client, tenant_id, asset_id)
    with Session() as db:
        row = db.query(ConnectorDelivery).first()
        payload = json.loads(row.payload_json)
    assert payload["id"] == proc["alert_id"] and payload["agent_framework"] == "artex"
    assert payload["source_ip"] == "203.0.113.9"

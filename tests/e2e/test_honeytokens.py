"""Honeytoken manager end to end: batch creation, detection through the sensor, revoke, expiry, isolation."""

import base64
from datetime import datetime, timedelta, timezone

from app.db.models import CanaryToken
from fastapi.testclient import TestClient
from runtime import main as runtime_main
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry
from sqlalchemy import update

from tests.e2e.test_counter_agent_and_code_deception import API, CTRL, SENSOR, _bootstrap, no_sleep  # noqa: F401
from honeytokens import fingerprint


def _wire(client, tid, asset):
    async def forward(event):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json=event.model_dump(mode="json"))
        assert r.status_code == 202, r.text

    runtime_registry.custom_emitter = forward
    runtime_registry.sessions = runtime_main.SessionMemory()
    rt = TestClient(runtime_app)
    rt.post("/_internal/routes", headers=CTRL, json={"asset_id": asset["id"], "tenant_id": tid, "template_id": "tpl-rest-ledger-api",
                                                    "endpoint_path": "/decoy/ledger", "counter_agent": {"mode": "observe"}})
    return rt


def _alerts(client, h, rule):
    return [a for a in client.get(f"{API}/sentinel/alerts", headers=h).json() if a["rule_id"] == rule]


def test_planted_login_used_at_a_lure_raises_canary_004(test_client, no_sleep):
    client, _ = test_client
    h, tid, asset = _bootstrap(client, "ht1@lab.io")
    made = client.post(f"{API}/honeytokens", headers=h, json={
        "kind": "login", "count": 3, "label": "Finance vault", "planted_in": "1Password / Finance / Legacy ERP",
        "lure_asset_id": asset["id"], "expires_in_days": 90}).json()["items"]
    assert len(made) == 3 and made[0]["label"] == "Finance vault #1" and made[0]["status"] == "active"
    tok = made[1]["fields"]
    assert tok["login_url"].endswith("/decoy/ledger/login") and made[1]["lure_name"] == "Ledger lure"

    rt = _wire(client, tid, asset)
    basic = base64.b64encode(f"{tok['username']}:{tok['password']}".encode()).decode()
    rt.get("/decoy/ledger/login", headers={"Authorization": f"Basic {basic}", "X-Decoy-Session": "s-thief"})
    runtime_registry.custom_emitter = None

    alerts = _alerts(client, h, "SENTINEL-CANARY-004")
    assert len(alerts) == 1 and alerts[0]["severity"] == "critical"
    assert "1Password / Finance / Legacy ERP" in alerts[0]["explanation"]
    items = {t["id"]: t for t in client.get(f"{API}/honeytokens", headers=h).json()["items"]}
    assert items[made[1]["id"]]["status"] == "triggered" and items[made[0]["id"]]["status"] == "active"
    summary = client.get(f"{API}/honeytokens", headers=h).json()["summary"]
    assert summary["triggered"] == 1 and summary["active"] == 2


def test_revoked_tokens_are_silent_expired_ones_still_alert_and_tenants_are_isolated(test_client, no_sleep):
    client, Session = test_client
    h, tid, asset = _bootstrap(client, "ht2@lab.io")
    other_h, other_tid, _ = _bootstrap(client, "ht2-other@lab.io")
    revoked, expired = (client.post(f"{API}/honeytokens", headers=h, json={
        "kind": "api_key", "label": name, "planted_in": "s3://backups/.env"}).json()["items"][0] for name in ("rev", "exp"))
    assert client.post(f"{API}/honeytokens/{revoked['id']}/revoke", headers=h).json()["status"] == "revoked"
    assert client.post(f"{API}/honeytokens/{revoked['id']}/revoke", headers=h).status_code == 409
    with Session() as db:
        db.execute(update(CanaryToken).where(CanaryToken.id == expired["id"])
                   .values(expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
        db.commit()

    def ingest(tenant, sid, secret):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tenant, "sensor_id": "s1", "asset_id": asset["id"], "session_id": sid,
            "event_action": "http_get_/v1", "idempotency_key": f"ht-{sid}",
            "credential_fingerprints": [fingerprint(secret)]})
        assert r.status_code in (202, 404, 403), r.text

    ingest(tid, "s-rev", revoked["fields"]["api_key"])
    assert _alerts(client, h, "SENTINEL-CANARY-004") == []
    ingest(tid, "s-exp", expired["fields"]["api_key"])
    hits = _alerts(client, h, "SENTINEL-CANARY-004")
    assert len(hits) == 1 and any("expired" in f for f in hits[0]["observed_facts"])
    ingest(other_tid, "s-x", expired["fields"]["api_key"])  # same fingerprint, other tenant: not theirs
    assert _alerts(client, other_h, "SENTINEL-CANARY-004") == []


def test_honeytoken_in_an_inventory_asset_counts_as_coverage(test_client):
    client, _ = test_client
    h, _, _ = _bootstrap(client, "ht3@lab.io")
    vault = client.post(f"{API}/inventory", headers=h, json={"name": "prod-vault", "kind": "secrets_store",
                                                             "criticality": "critical", "zone": "data"}).json()
    assert next(a for a in client.get(f"{API}/placement", headers=h).json()["assets"] if a["id"] == vault["id"])["status"] == "exposed"
    client.post(f"{API}/honeytokens", headers=h, json={"kind": "db_url", "label": "vault bait", "planted_in": "prod-vault/kv/reporting",
                                                       "inventory_asset_id": vault["id"]})
    plan = client.get(f"{API}/placement", headers=h).json()
    assert next(a for a in plan["assets"] if a["id"] == vault["id"])["status"] == "covered"
    assert client.post(f"{API}/honeytokens", headers=h, json={"kind": "nope", "label": "x", "planted_in": "y"}).status_code == 422

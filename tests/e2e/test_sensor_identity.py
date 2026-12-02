"""Per-sensor identity: signed ingest, tenant binding, replay window, rotation with grace, revocation, prod mode."""

import json
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.core.config import settings
from app.db.models import Sensor
from runtime import main as runtime_main
from sensor_auth import sign
from sqlalchemy import update

API = "/api/v1"


def _tenant(client, name):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": name, "email": f"{uuid4().hex[:8]}@{name.lower()}.io",
                                                     "password": "SensorLab!2026x", "full_name": "SOC Admin"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    lure = client.post(f"{API}/mirage/assets", headers=h, json={"name": f"{name} lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    return h, tid, lure


def _event(tid, asset_id, sensor_id):
    return {"tenant_id": tid, "sensor_id": sensor_id, "asset_id": asset_id, "session_id": f"s-{uuid4().hex[:6]}",
            "event_action": "http_get_/x", "idempotency_key": f"k-{uuid4()}",
            "redacted_payload": {"method": "GET", "path": "/admin"}}


def _post(client, sensor_id, secret, event, ts=None):
    body = json.dumps(event).encode()
    return client.post(f"{API}/ingest/events", content=body,
                       headers={"Content-Type": "application/json", "X-Sensor-Id": sensor_id, **sign(secret, body, ts)})


def test_enrolled_sensor_signs_and_is_bound_to_its_tenant(test_client):
    client, _ = test_client
    h_a, tid_a, lure_a = _tenant(client, "Alpha")
    h_b, tid_b, lure_b = _tenant(client, "Bravo")
    enrolled = client.post(f"{API}/sensors", headers=h_a, json={"name": "edge-eu-1"}).json()
    sid, secret = enrolled["sensor"]["id"], enrolled["secret"]
    assert sid.startswith("sns_") and "SENSOR_SECRET=" in enrolled["env"]
    assert "secret" not in json.dumps(client.get(f"{API}/sensors", headers=h_a).json()["items"])

    assert _post(client, sid, secret, _event(tid_a, lure_a["id"], sid)).status_code == 202
    # A compromised Alpha sensor cannot write into Bravo, nor pretend to be another sensor.
    spoof = _post(client, sid, secret, _event(tid_b, lure_b["id"], sid))
    assert spoof.status_code == 403
    assert client.get(f"{API}/telemetry/events", headers=h_b).json() == []
    assert _post(client, sid, secret, _event(tid_a, lure_a["id"], "runtime-edge-01")).status_code == 403
    # Wrong secret, tampered body, stale timestamp.
    assert _post(client, sid, "not-the-secret", _event(tid_a, lure_a["id"], sid)).status_code == 401
    ev = _event(tid_a, lure_a["id"], sid)
    body = json.dumps(ev).encode()
    hdr = {"Content-Type": "application/json", "X-Sensor-Id": sid, **sign(secret, body)}
    tampered = json.dumps({**ev, "session_id": "other"}).encode()
    assert client.post(f"{API}/ingest/events", content=tampered, headers=hdr).status_code == 401
    assert _post(client, sid, secret, _event(tid_a, lure_a["id"], sid), ts=int(time.time()) - 900).status_code == 401
    # Bravo cannot see or manage Alpha's sensor.
    assert client.get(f"{API}/sensors", headers=h_b).json()["items"] == []
    assert client.post(f"{API}/sensors/{sid}/revoke", headers=h_b).status_code == 404

    s = client.get(f"{API}/sensors", headers=h_a).json()["items"][0]
    assert s["events_received"] == 1 and s["rejected"] == 5 and s["last_seen_at"]


def test_rotation_keeps_the_old_secret_for_a_grace_period_and_revocation_is_immediate(test_client):
    client, Session = test_client
    h, tid, lure = _tenant(client, "Charlie")
    e = client.post(f"{API}/sensors", headers=h, json={"name": "edge-us-1"}).json()
    sid, old = e["sensor"]["id"], e["secret"]
    new = client.post(f"{API}/sensors/{sid}/rotate", headers=h).json()["secret"]
    assert new != old
    assert _post(client, sid, new, _event(tid, lure["id"], sid)).status_code == 202
    assert _post(client, sid, old, _event(tid, lure["id"], sid)).status_code == 202  # grace period
    with Session() as db:
        db.execute(update(Sensor).where(Sensor.id == sid).values(previous_valid_until=datetime.now(timezone.utc) - timedelta(seconds=1)))
        db.commit()
    assert _post(client, sid, old, _event(tid, lure["id"], sid)).status_code == 401
    assert client.post(f"{API}/sensors/{sid}/revoke", headers=h).json()["status"] == "revoked"
    assert _post(client, sid, new, _event(tid, lure["id"], sid)).status_code == 401
    assert client.post(f"{API}/sensors/{sid}/rotate", headers=h).status_code == 409


def test_production_rejects_the_shared_token_but_accepts_enrolled_sensors(test_client, monkeypatch):
    client, _ = test_client
    h, tid, lure = _tenant(client, "Delta")
    e = client.post(f"{API}/sensors", headers=h, json={"name": "edge-prod"}).json()
    monkeypatch.setattr(settings, "decoyntra_env", "production")
    shared = client.post(f"{API}/ingest/events", headers={"X-Sensor-Token": "test-sensor-shared-secret"},
                         json=_event(tid, lure["id"], "runtime-edge-01"))
    assert shared.status_code == 401 and "enrol" in shared.json()["detail"]
    assert _post(client, e["sensor"]["id"], e["secret"], _event(tid, lure["id"], e["sensor"]["id"])).status_code == 202
    assert client.get(f"{API}/sensors", headers=h).json()["shared_token_allowed"] is False


def test_runtime_signs_with_its_enrolled_identity(monkeypatch):
    from event_schema import DeceptionEvent
    from sensor_auth import verify

    monkeypatch.setattr(runtime_main, "SENSOR_SECRET", "sensor-secret-xyz")
    monkeypatch.setattr(runtime_main, "SENSOR_ID", "sns_abc")
    ev = DeceptionEvent(tenant_id="t", sensor_id="sns_abc", asset_id="a", session_id="s", event_action="x", idempotency_key="k")
    body, headers = runtime_main.ingest_request(ev)
    assert headers["X-Sensor-Id"] == "sns_abc" and "X-Sensor-Token" not in headers
    assert verify("sensor-secret-xyz", body, headers["X-Sensor-Timestamp"], headers["X-Sensor-Signature"])
    monkeypatch.setattr(runtime_main, "SENSOR_SECRET", "")
    assert "X-Sensor-Token" in runtime_main.ingest_request(ev)[1]

"""Learning API: anonymised snapshots, training, activation changing live classification, retirement."""

import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Learn Lab", "email": email,
                                                     "password": "LearnLab!2026xx", "full_name": "SOC"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ledger", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    return h, tid, asset


def _session(client, tid, asset_id, sid, n=5, gap=4.0, ua="python-httpx/0.27"):
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
    for i in range(n):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": asset_id, "session_id": sid,
            "timestamp": (t0 + timedelta(seconds=gap * i)).isoformat(), "event_action": "http_get_/internal",
            "idempotency_key": f"l-{uuid4()}", "redacted_payload": {"method": "GET", "path": f"/internal/secret-path-{i}"},
            "source_metadata": {"user_agent": ua, "source_ip": "198.51.100.23"}})
        assert r.status_code == 202, r.text


def test_snapshot_is_anonymised_versioned_and_hash_verified(test_client):
    client, _ = test_client
    h, tid, asset = _setup(client, "learn1@lab.io")
    _session(client, tid, asset["id"], "sess-very-identifiable")
    snap = client.post(f"{API}/learning/datasets", headers=h).json()
    assert snap["rows"] == 1 and snap["version"].startswith("ds-") and snap["schema_version"] == "1.0"
    exp = client.get(f"{API}/learning/datasets/{snap['id']}/export", headers=h)
    body = exp.text
    for leak in ("198.51.100.23", "python-httpx", "sess-very-identifiable", "secret-path"):
        assert leak not in body
    import hashlib
    assert hashlib.sha256(body.encode()).hexdigest() == snap["sha256"] == exp.headers["x-content-sha256"]
    row = json.loads(body.splitlines()[0])
    assert len(row["session"]) == 16 and "features" in row and row["label_source"] == "model"
    assert client.post(f"{API}/learning/datasets", headers=h).json()["version"].endswith("-2")


def test_train_activate_changes_live_classification_then_retire(test_client):
    client, _ = test_client
    h, tid, asset = _setup(client, "learn2@lab.io")
    assert client.post(f"{API}/learning/models", headers=h, json={"include_synthetic": False}).status_code == 422
    m = client.post(f"{API}/learning/models", headers=h, json={"include_synthetic": True, "synthetic_seeds": 4}).json()
    assert m["status"] == "candidate" and m["version"] == "behavior-lr-1" and m["training"]["train_sources"]["synthetic"] > 30
    assert m["evaluation"]["basis"] == "synthetic" and m["evaluation"]["synthetic"]["model"]["macro_f1"] is not None

    act = client.post(f"{API}/learning/models/{m['id']}/activate", headers=h).json()
    assert act["status"] == "active" and client.get(f"{API}/learning", headers=h).json()["active_model"] == "behavior-lr-1"
    _session(client, tid, asset["id"], "sess-after-activation")
    prof = client.get(f"{API}/sentinel/sessions/sess-after-activation/profile", headers=h).json()
    assert prof["model_version"] == "behavior-lr-1" and prof["evidence"][0]["feature"] == "learned_model"
    assert "heuristic said" in prof["evidence"][0]["note"]

    client.post(f"{API}/learning/models/{m['id']}/retire", headers=h)
    _session(client, tid, asset["id"], "sess-after-retire")
    prof = client.get(f"{API}/sentinel/sessions/sess-after-retire/profile", headers=h).json()
    assert prof["model_version"].startswith("behavior-heuristic")
    full = client.get(f"{API}/learning/models/{m['id']}", headers=h).json()
    assert "confusion" in full["evaluation"]["synthetic"]["model"] and len(full["weights"]["weights"]) == 4

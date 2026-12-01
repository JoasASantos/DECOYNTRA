"""Integration tests for event ingestion idempotency, benign-probe, and deployment controller."""

from uuid import uuid4


def test_ingestion_idempotency_and_benign_probe(test_client):
    client, _ = test_client

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "tenant_name": "Integration Lab",
            "email": "ops@integration.io",
            "password": "Integration!2026",
            "full_name": "Ops Engineer",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    tenant_id = reg.json()["user"]["tenant_id"]
    headers = {"Authorization": f"Bearer {token}"}

    asset = client.post(
        "/api/v1/mirage/assets",
        headers=headers,
        json={"name": "Helios API Lure", "template_id": "tpl-rest-ledger-api"},
    )
    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    deploy = client.post(f"/api/v1/mirage/assets/{asset_id}/deploy", headers=headers)
    assert deploy.status_code == 200

    # Duplicate idempotency_key should be deduplicated cleanly
    idem_key = f"idem-{uuid4()}"
    payload = {
        "tenant_id": tenant_id,
        "sensor_id": "runtime-edge-01",
        "asset_id": asset_id,
        "session_id": "sess-dup-01",
        "event_action": "http_get_/openapi.json",
        "idempotency_key": idem_key,
        "redacted_payload": {"method": "GET", "path": "/openapi.json"},
    }
    first = client.post("/api/v1/ingest/events", headers={"X-Sensor-Token": "test-sensor-shared-secret"}, json=payload)
    assert first.status_code == 202
    assert first.json()["processing"]["status"] == "processed"

    second = client.post("/api/v1/ingest/events", headers={"X-Sensor-Token": "test-sensor-shared-secret"}, json=payload)
    assert second.status_code == 202
    assert second.json()["processing"]["status"] == "duplicate"

    # Benign probe endpoint creates one additional event
    probe = client.post(f"/api/v1/mirage/assets/{asset_id}/benign-probe", headers=headers)
    assert probe.status_code == 200
    assert probe.json()["status"] == "processed"

    events = client.get("/api/v1/telemetry/events", headers=headers)
    assert events.status_code == 200
    assert len(events.json()) == 2

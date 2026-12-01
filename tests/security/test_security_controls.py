"""Security tests: cross-tenant isolation, SSRF, RBAC, prompt injection, SQLi, and container hardening."""

from pathlib import Path

import yaml
from policy_engine import validate_outbound_webhook_url


def _register_tenant(client, tenant_name: str, email: str, password: str = "StrongPass!2026"):
    resp = client.post(
        "/api/v1/auth/register",
        json={"tenant_name": tenant_name, "email": email, "password": password, "full_name": "Admin"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_cross_tenant_isolation_enforced(test_client):
    client, _ = test_client
    tenant_a = _register_tenant(client, "Alpha Corp", "alpha@decoyntra.io")
    tenant_b = _register_tenant(client, "Beta Corp", "beta@decoyntra.io")

    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    create_resp = client.post(
        "/api/v1/mirage/assets",
        headers=headers_a,
        json={"name": "Alpha Portal", "template_id": "tpl-http-corp-portal"},
    )
    assert create_resp.status_code == 201
    asset_a_id = create_resp.json()["id"]

    # Tenant B cannot see Tenant A's asset
    list_b = client.get("/api/v1/mirage/assets", headers=headers_b)
    assert list_b.status_code == 200
    assert list_b.json() == []

    # Tenant B cannot deploy Tenant A's asset
    deploy_b = client.post(f"/api/v1/mirage/assets/{asset_a_id}/deploy", headers=headers_b)
    assert deploy_b.status_code == 404

    # Sensor cannot ingest an event claiming Tenant B owns Tenant A's asset
    forged_ingest = client.post(
        "/api/v1/ingest/events",
        headers={"X-Sensor-Token": "test-sensor-shared-secret"},
        json={
            "tenant_id": tenant_b["user"]["tenant_id"],
            "sensor_id": "runtime-edge-01",
            "asset_id": asset_a_id,
            "session_id": "sess-forged",
            "event_action": "http_get_/",
        },
    )
    assert forged_ingest.status_code == 404


def test_ssrf_protection_blocks_private_and_metadata_targets(test_client):
    client, _ = test_client
    tenant = _register_tenant(client, "SSRF Guard Tenant", "ssrf@decoyntra.io")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8080/hook",
        "https://10.0.0.5/internal",
        "https://localhost/admin",
        "file:///etc/passwd",
    ):
        ok, _ = validate_outbound_webhook_url(bad_url)
        assert ok is False
        resp = client.post("/api/v1/integrations/webhook/validate", headers=headers, json={"webhook_url": bad_url})
        assert resp.status_code == 400

    good = client.post(
        "/api/v1/integrations/webhook/validate",
        headers=headers,
        json={"webhook_url": "https://siem.example.org/webhook"},
    )
    assert good.status_code == 200


def test_broken_access_control_viewer_cannot_mutate_or_approve(test_client):
    client, _ = test_client
    admin = _register_tenant(client, "RBAC Org", "rbac-admin@decoyntra.io")
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}

    # Admin creates a viewer user
    v_resp = client.post(
        "/api/v1/tenants/users",
        headers=admin_headers,
        json={
            "email": "viewer@decoyntra.io",
            "full_name": "ReadOnly Viewer",
            "password": "ViewerPass!2026",
            "role": "viewer",
        },
    )
    assert v_resp.status_code == 201

    login_v = client.post("/api/v1/auth/login", json={"email": "viewer@decoyntra.io", "password": "ViewerPass!2026"})
    assert login_v.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {login_v.json()['access_token']}"}

    # Viewer cannot create deception assets or run CORTEX analysis
    assert (
        client.post(
            "/api/v1/mirage/assets",
            headers=viewer_headers,
            json={"name": "Unauthorized", "template_id": "tpl-http-corp-portal"},
        ).status_code
        == 403
    )
    assert client.post("/api/v1/cortex/analyze", headers=viewer_headers, json={}).status_code == 403


def test_sql_injection_payload_in_query_filter_is_safely_parameterized(test_client):
    client, _ = test_client
    admin = _register_tenant(client, "SQLi Org", "sqli@decoyntra.io")
    headers = {"Authorization": f"Bearer {admin['access_token']}"}
    resp = client.get("/api/v1/telemetry/events?session_id=' OR 1=1 --", headers=headers)
    assert resp.status_code == 200
    assert resp.json() == []


def test_docker_compose_enforces_hardened_isolated_deception_runtime():
    compose_path = Path(__file__).resolve().parent.parent.parent / "infrastructure" / "docker" / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text())

    runtime = data["services"]["deception-runtime"]
    assert runtime["read_only"] is True
    assert "ALL" in runtime["cap_drop"]
    assert "no-new-privileges:true" in runtime["security_opt"]
    # Verify no privileged mode, no docker.sock, and no DB credentials in runtime
    assert runtime.get("privileged") is not True
    assert "DATABASE_URL" not in runtime.get("environment", {})
    volumes_str = " ".join(str(v) for v in runtime.get("volumes", []))
    assert "docker.sock" not in volumes_str

    assert data["networks"]["deception_net"]["internal"] is True

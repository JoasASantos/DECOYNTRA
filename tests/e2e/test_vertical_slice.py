"""End-to-end MVP vertical slice test: Auth -> MIRAGE -> Isolated Runtime -> Ingestion -> SENTINEL -> WebSocket -> CORTEX -> Policy -> Approval -> Audit."""

import os

from fastapi.testclient import TestClient
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry


def test_end_to_end_adaptive_deception_vertical_slice(test_client):
    client, _ = test_client

    # 1. Register tenant & administrator
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "tenant_name": "Vanguard Enterprise",
            "email": "ciso@vanguard-lab.io",
            "password": "Vanguard!2026Secure",
            "full_name": "CISO Operator",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    tenant_id = reg.json()["user"]["tenant_id"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Create campaign & provision synthetic HTTP portal asset
    camp = client.post(
        "/api/v1/mirage/campaigns",
        headers=headers,
        json={"name": "Perimeter Recon Trap", "objective": "Detect lateral SSO probing"},
    )
    assert camp.status_code == 201
    campaign_id = camp.json()["id"]

    asset = client.post(
        "/api/v1/mirage/assets",
        headers=headers,
        json={
            "name": "Aethelgard SSO Lure",
            "template_id": "tpl-http-corp-portal",
            "campaign_id": campaign_id,
            "endpoint_path": "/decoy/aethelgard-sso",
        },
    )
    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    # 3. Deploy asset into isolated deception runtime
    deploy = client.post(f"/api/v1/mirage/assets/{asset_id}/deploy", headers=headers)
    assert deploy.status_code == 200
    assert deploy.json()["lifecycle_status"] == "deployed"

    # Register the deployed asset route in the isolated runtime & wire its event emitter to Control Plane API
    async def forward_to_control_plane(event):
        client.post(
            "/api/v1/ingest/events",
            headers={"X-Sensor-Token": "test-sensor-shared-secret"},
            json=event.model_dump(mode="json"),
        )

    runtime_registry.custom_emitter = forward_to_control_plane
    with TestClient(runtime_app) as rt_client:
        rt_reg = rt_client.post(
            "/_internal/routes",
            headers={"X-Controller-Token": os.environ["CONTROLLER_TOKEN"]},
            json={
                "asset_id": asset_id,
                "tenant_id": tenant_id,
                "template_id": "tpl-http-corp-portal",
                "endpoint_path": "/decoy/aethelgard-sso",
                "campaign_id": campaign_id,
            },
        )
        assert rt_reg.status_code == 200

        # 4. Connect WebSocket telemetry feed for tenant, then trigger benign synthetic attacker hit with secret password
        with client.websocket_connect(f"/ws/telemetry?token={token}") as ws:
            connected_msg = ws.receive_json()
            assert connected_msg["type"] == "connected"

            # Simulated adversary posts credentials to the synthetic decoy portal
            decoy_resp = rt_client.post(
                "/decoy/aethelgard-sso/login",
                headers={"X-Decoy-Session": "sess-attacker-001", "Authorization": "Bearer leaked_canary_header"},
                data={"username": "j.smith", "password": "PLAINTEXT_NEVER_STORE_THIS"},
            )
            assert decoy_resp.status_code == 401

            live_frame = ws.receive_json()
            assert live_frame["type"] == "telemetry_event"
            assert live_frame["event"]["asset_id"] == asset_id
            assert live_frame["alert"] is not None
            assert live_frame["alert"]["rule_id"] == "SENTINEL-002"

    # 5. Verify secret was NEVER persisted in telemetry events
    events = client.get("/api/v1/telemetry/events", headers=headers)
    assert events.status_code == 200
    assert len(events.json()) == 1
    assert "PLAINTEXT_NEVER_STORE_THIS" not in events.text
    assert "leaked_canary_header" not in events.text

    # 6. Verify SENTINEL alert & analyst triage
    alerts = client.get("/api/v1/sentinel/alerts", headers=headers)
    assert alerts.status_code == 200
    assert len(alerts.json()) == 1
    alert_id = alerts.json()[0]["id"]
    assert alerts.json()[0]["risk_score"] >= 80

    triage = client.patch(
        f"/api/v1/sentinel/alerts/{alert_id}",
        headers=headers,
        json={"status": "investigating", "analyst_notes": "Confirmed synthetic portal probe."},
    )
    assert triage.status_code == 200

    # 7. Run CORTEX recommendation-only analysis & verify Policy Engine + Approval Queue
    cortex_res = client.post("/api/v1/cortex/analyze", headers=headers, json={})
    assert cortex_res.status_code == 200
    recs = cortex_res.json()["recommendations"]
    assert len(recs) >= 1
    assert recs[0]["policy_status"] == "requires_approval"
    assert recs[0]["approval_status"] == "pending"

    # Approve recommendation
    approve_res = client.post(
        f"/api/v1/approvals/{recs[0]['id']}/decide",
        headers=headers,
        json={"decision": "approved", "comment": "Approved decoy rotation"},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["approval_status"] == "approved"

    # 8. Verify complete workflow is auditable with unbroken hash chain
    verify = client.get("/api/v1/audit-logs/verify", headers=headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["entries_verified"] >= 6

    # 9. Verify Command Center live KPIs & experimental AFI
    cc = client.get("/api/v1/metrics/command-center", headers=headers)
    assert cc.status_code == 200
    assert cc.json()["kpis"]["active_deception_assets"] == 1
    assert cc.json()["kpis"]["deception_interactions"] == 1
    assert cc.json()["afi"]["experimental"] is True

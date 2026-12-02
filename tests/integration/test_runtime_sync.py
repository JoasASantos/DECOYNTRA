"""Runtime reconcile: re-push lures a sensor lost or serves stale, retire undeployed ones."""

import asyncio
import json

from app.routers import mirage
from app.services import runtime_sync
from fastapi.testclient import TestClient
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry

API = "/api/v1"
CTRL = {"X-Controller-Token": "test-controller-token"}


def test_reconcile_repushes_missing_and_drifted_and_retires(test_client, monkeypatch):
    client, Session = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Sync Lab", "email": "sync@lab.io",
                                                     "password": "SyncLab!2026xx", "full_name": "SOC"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    a, b, c = (client.post(f"{API}/mirage/assets", headers=h, json={"name": n, "template_id": "tpl-rest-ledger-api"}).json()
               for n in ("Alpha", "Bravo", "Charlie"))
    for x in (a, b, c):
        client.post(f"{API}/mirage/assets/{x['id']}/deploy", headers=h)

    rt = TestClient(runtime_app)
    runtime_registry.assets_by_prefix.clear()
    monkeypatch.setattr(runtime_sync.settings, "controller_token", "test-controller-token")

    async def routes():
        return rt.get("/_internal/routes", headers=CTRL).json()

    async def push(action, asset):  # stands in for the deployment controller, straight to the runtime
        if action == "deploy":
            ca = json.loads(asset.config_json or "{}").get("counter_agent", mirage.DEFAULT_COUNTER_AGENT)
            rt.post("/_internal/routes", headers=CTRL, json={"asset_id": asset.id, "tenant_id": asset.tenant_id,
                    "template_id": asset.template_id, "endpoint_path": asset.endpoint_path, "counter_agent": ca})
        else:
            rt.delete(f"/_internal/routes/{asset.id}", headers=CTRL)
        return "healthy"

    monkeypatch.setattr(runtime_sync, "runtime_routes", routes)
    monkeypatch.setattr(mirage, "_notify_deployment_controller", push)

    # Sensor "restarted": nothing served. Then a stale config for Bravo, and Charlie retired in the DB but still served.
    status = client.get(f"{API}/mirage/runtime/status", headers=h).json()
    assert status == {**status, "reachable": True, "deployed": 3, "missing": 3, "in_sync": 0}
    asyncio.run(push("deploy", type("A", (), {"id": b["id"], "tenant_id": tid, "template_id": "tpl-rest-ledger-api",
                                              "endpoint_path": b["endpoint_path"], "config_json": '{"counter_agent": {"mode": "observe"}}'})()))
    client.post(f"{API}/mirage/assets/{c['id']}/retire", headers=h)
    asyncio.run(push("deploy", type("A", (), {"id": c["id"], "tenant_id": tid, "template_id": "tpl-rest-ledger-api",
                                              "endpoint_path": c["endpoint_path"], "config_json": "{}"})()))

    res = client.post(f"{API}/mirage/runtime/sync", headers=h).json()
    assert res["missing"] == 1 and res["drifted"] == 1 and res["retired"] == 1 and res["pushed"] == 2
    served = {r["asset_id"] for r in rt.get("/_internal/routes", headers=CTRL).json()}
    assert served == {a["id"], b["id"]}
    after = client.get(f"{API}/mirage/runtime/status", headers=h).json()
    assert after["in_sync"] == 2 and after["deployed"] == 2 and after["missing"] == after["drifted"] == 0
    runtime_registry.assets_by_prefix.clear()


def test_status_reports_unreachable_sensor(test_client, monkeypatch):
    client, _ = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Sync Lab 2", "email": "sync2@lab.io",
                                                     "password": "SyncLab!2026xx", "full_name": "SOC"}).json()

    async def down():
        return None

    monkeypatch.setattr(runtime_sync, "runtime_routes", down)
    r = client.get(f"{API}/mirage/runtime/status", headers={"Authorization": f"Bearer {reg['access_token']}"}).json()
    assert r["reachable"] is False

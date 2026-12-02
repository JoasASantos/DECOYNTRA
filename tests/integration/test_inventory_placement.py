"""Inventory import/sync and placement recommendations through the API."""

API = "/api/v1"

CSV = """name,kind,environment,zone,criticality,internet_facing,links
shop.acme.example,web_app,production,dmz,high,yes,payments-api
payments-api,api,production,app,critical,no,ledger-db
ledger-db,database,production,data,critical,no,
broken,spaceship,production,dmz,high,no,
"""


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Placement Lab", "email": email,
                                                     "password": "PlacementLab!2026", "full_name": "SOC"})
    return {"Authorization": f"Bearer {reg.json()['access_token']}"}


def test_import_then_place_a_lure_and_coverage_goes_up(test_client):
    client, _ = test_client
    h = _setup(client, "pl1@lab.io")
    res = client.post(f"{API}/inventory/import", headers=h, json={"format": "csv", "content": CSV}).json()
    assert res["created"] == 3 and res["error_count"] == 1 and "kind must be" in res["errors"][0]["error"]
    again = client.post(f"{API}/inventory/import", headers=h, json={"format": "csv", "content": CSV}).json()
    assert again["created"] == 0 and again["updated"] == 3  # dedup by key
    items = client.get(f"{API}/inventory", headers=h).json()["items"]
    assert len(items) == 3 and next(i for i in items if i["name"] == "payments-api")["links"] == ["ledger-db"]

    plan = client.get(f"{API}/placement?budget=2", headers=h).json()
    assert plan["coverage"]["before_pct"] == 0 and len(plan["placements"]) == 2
    top = plan["placements"][0]
    assert top["action"] == "deploy_lure" and top["template_id"] and top["reasons"]

    lure = client.post(f"{API}/mirage/assets", headers=h, json={
        "name": f"Decoy {top['asset_name']}", "template_id": top["template_id"], "deployment_location": top["zone"],
        "tags": ["placement", f"covers:{top['asset_id']}"]}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    after = client.get(f"{API}/placement?budget=2", headers=h).json()
    assert after["coverage"]["before_pct"] > 0
    assert next(a for a in after["assets"] if a["id"] == top["asset_id"])["status"] == "covered"
    assert all(p["asset_id"] != top["asset_id"] for p in after["placements"])


def test_sync_from_digital_twin_is_idempotent_and_keeps_operator_edits(test_client):
    client, _ = test_client
    h = _setup(client, "pl2@lab.io")
    client.post(f"{API}/twin/init-fixtures", headers=h)
    first = client.post(f"{API}/inventory/sync", headers=h).json()
    assert first["twin"] == 4 and first["created"] == 4
    items = client.get(f"{API}/inventory", headers=h).json()["items"]
    gw = next(i for i in items if i["key"] == "zone-edge-gw")
    assert gw["internet_facing"] and gw["links"] == ["app-core-erp"] and gw["sources"][0]["source"] == "digital_twin"
    edited = client.put(f"{API}/inventory/{gw['id']}", headers=h, json={**{k: gw[k] for k in (
        "name", "kind", "environment", "zone", "internet_facing", "owner", "links", "tags")}, "criticality": "critical"}).json()
    assert edited["criticality"] == "critical"
    second = client.post(f"{API}/inventory/sync", headers=h).json()
    assert second["created"] == 0
    gw2 = next(i for i in client.get(f"{API}/inventory", headers=h).json()["items"] if i["key"] == "zone-edge-gw")
    assert gw2["criticality"] == "critical"  # sync does not overwrite what an operator set
    assert client.delete(f"{API}/inventory/{gw['id']}", headers=h).status_code == 204
    assert client.post(f"{API}/inventory/import", headers=h, json={"format": "json", "content": "{bad"}).status_code == 422

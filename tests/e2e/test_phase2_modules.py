"""Phase 2 smoke tests: MORPH, TWIN, ATLAS, ZERO, HUNT, PROOF, Research Lab + tenant isolation."""

API = "/api/v1"


def _register(client, email, tenant):
    r = client.post(
        f"{API}/auth/register",
        json={"tenant_name": tenant, "email": email, "password": "Vanguard!2026Secure", "full_name": "Operator"},
    )
    assert r.status_code == 201
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_phase2_modules_smoke(test_client):
    client, _ = test_client
    h = _register(client, "a@phase2-lab.io", "Phase2 A")

    # TWIN + ATLAS
    assert client.post(f"{API}/twin/init-fixtures", headers=h).status_code == 201
    node = client.post(
        f"{API}/twin/nodes", headers=h, json={"node_key": "app-billing", "label": "Billing App"}
    )
    assert node.status_code == 201
    assert client.get(f"{API}/twin/topology", headers=h).status_code == 200
    assert client.get(f"{API}/atlas/graph", headers=h).status_code == 200

    # MORPH
    assert client.get(f"{API}/morph/drift", headers=h).status_code == 200

    # ZERO
    ing = client.post(
        f"{API}/zero/ingest", headers=h, json={"cve_id": "CVE-2021-44228", "asset_ref": "svc-web-01", "cvss_score": 10.0}
    )
    assert ing.status_code == 201
    exposures = client.get(f"{API}/zero/exposures", headers=h)
    assert exposures.status_code == 200

    # HUNT
    ind = client.post(f"{API}/hunt/indicators", headers=h, json={"indicator_type": "ipv4", "value": "203.0.113.7"})
    assert ind.status_code == 201
    assert client.get(f"{API}/hunt/search", headers=h).status_code == 200
    assert client.get(f"{API}/hunt/export/stix", headers=h).status_code == 200

    # PROOF + Research Lab
    scenarios = client.get(f"{API}/proof/scenarios", headers=h)
    assert scenarios.status_code == 200
    assert client.get(f"{API}/proof/runs", headers=h).status_code == 200
    exp = client.post(f"{API}/research/experiments", headers=h, json={"name": "static-vs-adaptive"})
    assert exp.status_code == 201
    assert client.get(f"{API}/research/experiments", headers=h).status_code == 200


def test_phase2_requires_auth_and_isolates_tenants(test_client):
    client, _ = test_client
    for path in ("/twin/topology", "/zero/exposures", "/hunt/indicators", "/proof/scenarios", "/atlas/graph"):
        assert client.get(f"{API}{path}").status_code in (401, 403)

    ha = _register(client, "a@iso-lab.io", "Iso A")
    hb = _register(client, "b@iso-lab.io", "Iso B")
    client.post(f"{API}/hunt/indicators", headers=ha, json={"indicator_type": "ipv4", "value": "198.51.100.9"})
    assert "198.51.100.9" in client.get(f"{API}/hunt/indicators", headers=ha).text
    assert "198.51.100.9" not in client.get(f"{API}/hunt/indicators", headers=hb).text


def test_benchmark_runs_are_stored_exported_and_write_no_telemetry(test_client):
    client, _ = test_client
    reg = client.post("/api/v1/auth/register", json={"tenant_name": "Bench Lab", "email": "bench@lab.io",
                                                      "password": "BenchLab!2026x", "full_name": "SOC"}).json()
    h = {"Authorization": f"Bearer {reg['access_token']}"}
    run = client.post("/api/v1/validation/benchmarks", headers=h, json={"seeds": 2})
    assert run.status_code == 201, run.text
    rid = run.json()["id"]
    assert set(run.json()["overall"]) == {"static", "adaptive", "adaptive_behavior"}
    assert client.get("/api/v1/validation/benchmarks", headers=h).json()[0]["id"] == rid
    full = client.get(f"/api/v1/validation/benchmarks/{rid}", headers=h).json()
    assert len(full["runs"]) == 2 * 5 * 3
    exp = client.get(f"/api/v1/validation/benchmarks/{rid}/export", headers=h)
    assert exp.headers["content-disposition"].startswith("attachment")
    assert client.get("/api/v1/telemetry/events", headers=h).json() == []
    assert client.get("/api/v1/sentinel/alerts", headers=h).json() == []

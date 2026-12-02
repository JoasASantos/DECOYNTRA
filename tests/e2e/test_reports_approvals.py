"""Reports (JSON, PDF via Typst, CSV, schedules) and multi-approver approvals."""

import csv
import io
import json
import shutil
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from app.db.models import DefensiveRecommendation
from app.services import connector_dispatch

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}


def _tenant(client, name="Report Lab"):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": name, "email": f"{uuid4().hex[:8]}@rep.io",
                                                     "password": "ReportLab!2026x", "full_name": "SOC Lead"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]
    lure = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Report lure", "template_id": "tpl-rest-ledger-api"}).json()
    client.post(f"{API}/mirage/assets/{lure['id']}/deploy", headers=h)
    for i in range(4):
        client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": lure["id"], "session_id": "rep-s", "event_action": "x",
            "idempotency_key": f"r-{uuid4()}", "redacted_payload": {"method": "GET", "path": f"/.env{i}"},
            "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "198.51.100.9"}})
    return h, tid, lure


def test_executive_json_maps_frameworks_with_evidence_and_csv_exports(test_client):
    client, _ = test_client
    h, _, _ = _tenant(client)
    d = client.get(f"{API}/reports/executive?days=7", headers=h).json()
    assert d["headline"]["detections"] >= 1 and d["headline"]["critical"] >= 1 and d["frameworks"][0]["name"] == "artex"
    assert any(t["id"] == "T1552" and t["tactic"] == "Credential Access" for t in d["attack"])
    csf = {m["id"]: m for m in d["frameworks_mapping"]["nist_csf_2"]}
    assert csf["DE.CM"]["supported"] and "live lures" in csf["DE.CM"]["evidence"]
    assert {m["id"] for m in d["frameworks_mapping"]["iso_27001_2022"]} >= {"A.5.7", "A.8.16"}
    for ds in ("detections", "sessions", "adaptations", "autopilot", "honeytokens", "sensors"):
        r = client.get(f"{API}/reports/export/{ds}?days=7", headers=h)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
        rows = list(csv.reader(io.StringIO(r.text)))
        assert rows and rows[0]
    det = list(csv.DictReader(io.StringIO(client.get(f"{API}/reports/export/detections", headers=h).text)))
    assert det and det[0]["agent_framework"] == "artex"
    assert client.get(f"{API}/reports/export/passwords", headers=h).status_code == 404


@pytest.mark.skipif(shutil.which("typst") is None, reason="typst not installed")
def test_pdf_is_rendered_by_typst(test_client):
    client, _ = test_client
    h, _, _ = _tenant(client)
    r = client.get(f"{API}/reports/executive?days=7&format=pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and len(r.content) > 20_000
    assert client.get(f"{API}/reports/capabilities", headers=h).json()["pdf"] is True


def test_schedule_generates_stores_and_announces(test_client, monkeypatch):
    client, _ = test_client
    sent = []

    def rec(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, text="ok")

    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(rec))
    h, _, _ = _tenant(client)
    slack = client.post(f"{API}/connectors", headers=h, json={"connector_type": "slack", "name": "SOC channel", "config": {},
                                                              "secrets": {"webhook_url": "https://hooks.slack.com/services/T0/B0/x"}}).json()
    s = client.post(f"{API}/reports/schedules", headers=h, json={"name": "Weekly SOC", "cadence": "weekly", "period_days": 7,
                                                                  "connector_ids": [slack["id"]]}).json()
    assert s["next_run_at"] > datetime.now(timezone.utc).isoformat()
    run = client.post(f"{API}/reports/schedules/{s['id']}/run", headers=h).json()
    assert run["delivered"][0]["ok"] and "7-day deception report" in json.dumps(sent)
    assert run["headline"]["detections"] >= 1
    listed = client.get(f"{API}/reports/schedules", headers=h).json()
    assert listed["runs"][0]["id"] == run["id"]
    if run["has_pdf"]:
        assert client.get(f"{API}/reports/runs/{run['id']}/pdf", headers=h).content.startswith(b"%PDF")
    assert client.post(f"{API}/reports/schedules", headers=h, json={"name": "Bad dest", "connector_ids": ["nope"]}).status_code == 404


def test_due_schedules_run_and_advance(test_client):
    import asyncio

    from app.services import report_schedules

    client, Session = test_client
    h, _, _ = _tenant(client)
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    s = client.post(f"{API}/reports/schedules", headers=h, json={"name": "Monthly", "cadence": "monthly", "period_days": 30,
                                                                  "first_run_at": past}).json()
    with Session() as db:
        bind = db.get_bind()
    assert asyncio.run(report_schedules.run_due(bind)) >= 1
    after = next(x for x in client.get(f"{API}/reports/schedules", headers=h).json()["schedules"] if x["id"] == s["id"])
    assert after["last_run_at"] and after["next_run_at"] > datetime.now(timezone.utc).isoformat()


def test_high_risk_actions_need_two_different_people(test_client):
    client, Session = test_client
    h, tid, _ = _tenant(client, "Approvals Lab")
    client.post(f"{API}/tenants/users", headers=h, json={"email": "second@rep.io", "full_name": "Second Admin",
                                                          "password": "SecondAdmin!2026", "role": "administrator"})
    h2 = {"Authorization": "Bearer " + client.post(f"{API}/auth/login", json={"email": "second@rep.io", "password": "SecondAdmin!2026"}).json()["access_token"]}
    assert client.put(f"{API}/approvals/policy", headers=h, json={"high": 2, "critical": 3}).json()["required"]["high"] == 2
    assert client.put(f"{API}/approvals/policy", headers=h2, json={"high": 1}).status_code == 200  # admins may change it
    client.put(f"{API}/approvals/policy", headers=h, json={"high": 2, "critical": 3})
    with Session() as db:
        recs = []
        for risk in ("high", "low"):
            r = DefensiveRecommendation(tenant_id=tid, source_module="ATLAS", agent_name="planner", action_type="block_ip",
                                        title=f"Block attacker ({risk})", rationale="x", rollback_strategy="unblock", risk_level=risk,
                                        expires_at=datetime.now(timezone.utc) + timedelta(days=1))
            db.add(r)
            recs.append(r)
        db.commit()
        high, low = recs[0].id, recs[1].id
    first = client.post(f"{API}/approvals/{high}/decide", headers=h, json={"decision": "approved", "comment": "ok"}).json()
    assert first["approval_status"] == "pending" and first["approvals"] == 1 and first["required_approvals"] == 2
    assert client.post(f"{API}/approvals/{high}/decide", headers=h, json={"decision": "approved"}).status_code == 409  # same person
    second = client.post(f"{API}/approvals/{high}/decide", headers=h2, json={"decision": "approved"}).json()
    assert second["approval_status"] == "approved"
    listed = {r["id"]: r for r in client.get(f"{API}/approvals", headers=h).json()}
    assert [v["email"] for v in listed[high]["votes"]] == [listed[high]["votes"][0]["email"], "second@rep.io"]
    assert client.post(f"{API}/approvals/{low}/decide", headers=h2, json={"decision": "rejected", "comment": "not now"}).json()["approval_status"] == "rejected"
    assert client.post(f"{API}/approvals/{low}/decide", headers=h, json={"decision": "approved"}).status_code == 409

"""Closed loop, measure stage: before/after comparison of an applied adaptation, verdicts, revert."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.db.models import DeceptionAdaptation
from sqlalchemy import update

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}
T0 = (datetime.now(timezone.utc) - timedelta(days=2)).replace(microsecond=0)


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Measure Lab", "email": email,
                                                     "password": "MeasureLab!2026", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tid = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ledger", "template_id": "tpl-rest-ledger-api",
                                                                 "counter_agent": {"mode": "observe"}}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    return h, tid, asset


def _agent_session(client, tid, asset_id, sid, start, requests, delay_ms, engaged):
    for i in range(requests):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": asset_id, "session_id": sid,
            "timestamp": (start + timedelta(seconds=5 * i)).isoformat(), "event_action": "http_get_/internal",
            "idempotency_key": f"m-{uuid4()}",
            "redacted_payload": {"method": "GET", "path": f"/internal/p{i}",
                                 "counter_agent": {"engaged": True, "delay_ms": delay_ms, "tactics": ["tarpit"]} if engaged else None},
            "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "203.0.113.5"}})
        assert r.status_code == 202, r.text


def _backdate(Session, adaptation_id, when):
    with Session() as db:
        db.execute(update(DeceptionAdaptation).where(DeceptionAdaptation.id == adaptation_id).values(applied_at=when))
        db.commit()


def test_engaging_agents_is_measured_as_improved_then_reverted(test_client):
    client, Session = test_client
    h, tid, asset = _setup(client, "m1@lab.io")
    for k in range(3):  # before: observe only
        _agent_session(client, tid, asset["id"], f"before-{k}", T0 - timedelta(hours=10 - k), 2, 0, engaged=False)
    for k in range(3):  # after: engaged, tarpit burning time
        _agent_session(client, tid, asset["id"], f"after-{k}", T0 + timedelta(hours=2 + k), 4, 1500, engaged=True)

    applied = client.post(f"{API}/adaptations", headers=h, json={
        "asset_id": asset["id"], "config": {"mode": "engage"}, "recommendation_id": "engage-counter-agent",
        "title": "Engage agents on Ledger"}).json()
    assert applied["source"] == "recommendation" and applied["before"]["mode"] == "observe"
    _backdate(Session, applied["id"], T0)

    res = client.get(f"{API}/adaptations", headers=h).json()
    m = res["items"][0]["measurement"]
    assert m["status"] == "measured", m
    assert m["before"]["agent_sessions"] == 3 and m["after"]["agent_sessions"] == 3
    assert m["before"]["time_burned_per_agent_session_s"] == 0 and m["after"]["time_burned_per_agent_session_s"] == 6.0
    assert m["after"]["requests_per_agent_session"] == 4.0
    assert m["verdict"] == "improved" and "observational" in m["caveat"].lower()
    assert res["summary"] == {"improved": 1}

    rev = client.post(f"{API}/adaptations/{applied['id']}/revert", headers=h).json()
    assert rev["revert_adaptation"]["after"]["mode"] == "observe" and rev["revert_adaptation"]["source"] == "revert"
    assert client.get(f"{API}/mirage/assets", headers=h).json()[0]["counter_agent"]["mode"] == "observe"
    assert client.post(f"{API}/adaptations/{applied['id']}/revert", headers=h).status_code == 409
    statuses = {i["source"]: i["measurement"]["status"] for i in client.get(f"{API}/adaptations", headers=h).json()["items"]}
    assert statuses["recommendation"] == "reverted"


def test_small_samples_are_insufficient_data_and_manual_changes_are_recorded(test_client):
    client, Session = test_client
    h, tid, asset = _setup(client, "m2@lab.io")
    _agent_session(client, tid, asset["id"], "lone-before", T0 - timedelta(hours=3), 3, 0, engaged=False)
    _agent_session(client, tid, asset["id"], "lone-after", T0 + timedelta(hours=3), 3, 2000, engaged=True)

    manual = client.put(f"{API}/mirage/assets/{asset['id']}/counter-agent", headers=h, json={"mode": "engage"}).json()
    assert manual["adaptation_id"]
    _backdate(Session, manual["adaptation_id"], T0)
    item = client.get(f"{API}/adaptations", headers=h).json()["items"][0]
    assert item["source"] == "manual"
    assert item["measurement"]["verdict"] == "insufficient_data"
    assert "at least 2 agent sessions" in item["measurement"]["reason"]


def test_recent_change_is_still_measuring(test_client):
    client, _ = test_client
    h, tid, asset = _setup(client, "m3@lab.io")
    applied = client.post(f"{API}/adaptations", headers=h, json={"asset_id": asset["id"], "config": {"mode": "engage"}}).json()
    assert applied["measurement"]["status"] == "measuring"
    assert 0 <= applied["measurement"]["window"]["progress"] < 0.05


def test_final_measurements_are_cached_and_backfill_matches_ingest(test_client):
    import json as _json

    from app.db.models import DeceptionEventRecord
    from app.services.event_derive import DERIVED_VERSION, backfill, derive

    client, Session = test_client
    h, tid, asset = _setup(client, "m4@lab.io")
    for k in range(2):
        _agent_session(client, tid, asset["id"], f"b-{k}", T0 - timedelta(hours=5 - k), 2, 0, engaged=False)
        _agent_session(client, tid, asset["id"], f"a-{k}", T0 + timedelta(hours=2 + k), 3, 1000, engaged=True)
    applied = client.post(f"{API}/adaptations", headers=h, json={"asset_id": asset["id"], "config": {"mode": "engage"}}).json()
    _backdate(Session, applied["id"], T0)
    first = client.get(f"{API}/adaptations", headers=h).json()["items"][0]["measurement"]
    with Session() as db:
        stored = db.get(DeceptionAdaptation, applied["id"]).measurement_json
        assert stored and _json.loads(stored)["verdict"] == first["verdict"] == "improved"
        # Every ingested event carries derived columns equal to what the payload says.
        rows = db.query(DeceptionEventRecord).filter_by(tenant_id=tid).all()
        for r in rows:
            d = derive(_json.loads(r.redacted_payload_json), _json.loads(r.signature_hits_json))
            assert r.derived_version == DERIVED_VERSION and r.ca_delay_ms == d["ca_delay_ms"] and r.best_tier == d["best_tier"]
        # Simulate rows stored before the columns existed, then backfill: same values back.
        db.query(DeceptionEventRecord).filter_by(tenant_id=tid).update({"derived_version": 0, "ca_delay_ms": 0, "best_tier": None})
        db.commit()
        assert backfill(db, tid) == len(rows)
        db.commit()
    assert client.get(f"{API}/adaptations", headers=h).json()["items"][0]["measurement"] == first
    with Session() as db:
        db.query(DeceptionAdaptation).filter_by(id=applied["id"]).update({"measurement_json": None})
        db.commit()
    assert client.get(f"{API}/adaptations", headers=h).json()["items"][0]["measurement"] == first  # recomputed from backfilled columns

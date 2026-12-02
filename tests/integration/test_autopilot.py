"""Autopilot: adaptations applied without a human, inside the tenant's policy and guardrails."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.db.models import DeceptionAdaptation
from sqlalchemy import select, update

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}
T0 = (datetime.now(timezone.utc) - timedelta(days=2)).replace(microsecond=0)


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Autopilot Lab", "email": email,
                                                     "password": "AutopilotLab!2026", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tid = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ledger", "template_id": "tpl-rest-ledger-api",
                                                                 "counter_agent": {"mode": "observe"}}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    return h, tid, asset


def _agent_session(client, tid, asset_id, sid, start, requests=3, delay_ms=0):
    for i in range(requests):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
            "tenant_id": tid, "sensor_id": "s1", "asset_id": asset_id, "session_id": sid,
            "timestamp": (start + timedelta(seconds=5 * i)).isoformat(), "event_action": "http_get_/internal",
            "idempotency_key": f"a-{uuid4()}",
            "redacted_payload": {"method": "GET", "path": f"/internal/p{i}",
                                 "counter_agent": {"engaged": True, "delay_ms": delay_ms} if delay_ms else None},
            "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "203.0.113.9"}})
        assert r.status_code == 202, r.text


def _mode(client, h, mode, **cfg):
    r = client.put(f"{API}/autopilot/policy", headers=h, json={"mode": mode, **cfg})
    assert r.status_code == 200, r.text
    return r.json()


def _lure_mode(client, h):
    return client.get(f"{API}/mirage/assets", headers=h).json()[0]["counter_agent"]["mode"]


def test_autopilot_is_off_by_default_and_changes_nothing(test_client):
    client, _ = test_client
    h, tid, asset = _setup(client, "ap1@lab.io")
    state = client.get(f"{API}/autopilot", headers=h).json()
    assert state["policy"]["mode"] == "off" and {e["id"] for e in state["eligible"]} >= {"engage-counter-agent"}
    _agent_session(client, tid, asset["id"], "s-off", datetime.now(timezone.utc))
    assert client.get(f"{API}/autopilot", headers=h).json()["decisions"] == []
    assert _lure_mode(client, h) == "observe"


def test_dry_run_records_what_it_would_do_without_changing_the_lure(test_client):
    client, _ = test_client
    h, tid, asset = _setup(client, "ap2@lab.io")
    _mode(client, h, "dry_run")
    _agent_session(client, tid, asset["id"], "s-dry", datetime.now(timezone.utc))
    decisions = client.get(f"{API}/autopilot", headers=h).json()["decisions"]
    assert decisions and decisions[0]["decision"] == "would_apply"
    assert decisions[0]["recommendation_id"] == "engage-counter-agent" and decisions[0]["asset_name"] == "Ledger"
    assert _lure_mode(client, h) == "observe"
    assert client.get(f"{API}/adaptations", headers=h).json()["items"] == []


def test_auto_applies_once_respects_cooldown_and_never_redoes_an_operator_revert(test_client):
    client, Session = test_client
    h, tid, asset = _setup(client, "ap3@lab.io")
    _mode(client, h, "auto", cooldown_hours=1)
    _agent_session(client, tid, asset["id"], "s-auto", datetime.now(timezone.utc))
    assert _lure_mode(client, h) == "engage"
    state = client.get(f"{API}/autopilot", headers=h).json()
    applied = [d for d in state["decisions"] if d["decision"] == "applied"]
    assert len(applied) == 1 and applied[0]["adaptation_id"] and state["stats"]["applied_24h"] == 1
    items = client.get(f"{API}/adaptations", headers=h).json()["items"]
    assert items[0]["source"] == "auto" and items[0]["applied_by"] == "autopilot"
    rows = client.get(f"{API}/audit-logs", headers=h).json()
    assert any(r["action"] == "mirage.counter_agent.updated" and r["actor_id"] == "autopilot" for r in rows)

    # Operator reverts it: the autopilot must not re-apply, even after the cooldown.
    assert client.post(f"{API}/adaptations/{applied[0]['adaptation_id']}/revert", headers=h).status_code == 200
    with Session() as db:
        db.execute(update(DeceptionAdaptation).where(DeceptionAdaptation.source == "auto")
                   .values(applied_at=datetime.now(timezone.utc) - timedelta(hours=3)))
        db.commit()
    _agent_session(client, tid, asset["id"], "s-again", datetime.now(timezone.utc))
    assert _lure_mode(client, h) == "observe"
    skipped = [d for d in client.get(f"{API}/autopilot", headers=h).json()["decisions"] if d["decision"] == "skipped"]
    assert any("reverted" in d["reason"] for d in skipped)


def test_change_measured_worse_is_reverted_automatically(test_client):
    client, Session = test_client
    h, tid, asset = _setup(client, "ap4@lab.io")
    _mode(client, h, "auto")
    _agent_session(client, tid, asset["id"], "trigger", T0 - timedelta(hours=30))  # outside both windows
    assert _lure_mode(client, h) == "engage"
    for k in range(3):  # before: lots of agent time burned
        _agent_session(client, tid, asset["id"], f"b{k}", T0 - timedelta(hours=10 - k), delay_ms=2000)
    for k in range(3):  # after: none
        _agent_session(client, tid, asset["id"], f"a{k}", T0 + timedelta(hours=2 + k))
    with Session() as db:
        db.execute(update(DeceptionAdaptation).where(DeceptionAdaptation.source == "auto").values(applied_at=T0))
        db.commit()

    state = client.get(f"{API}/autopilot", headers=h).json()
    reverted = [d for d in state["decisions"] if d["decision"] == "auto_reverted"]
    assert len(reverted) == 1 and "worse" in reverted[0]["reason"].lower()
    assert _lure_mode(client, h) == "observe"
    with Session() as db:
        auto = db.scalars(select(DeceptionAdaptation).where(DeceptionAdaptation.source == "auto")).one()
        assert auto.reverted_at is not None
    # Settled once: a second check records nothing new.
    again = client.get(f"{API}/autopilot", headers=h).json()["decisions"]
    assert len([d for d in again if d["decision"] == "auto_reverted"]) == 1


def test_only_administrators_set_the_policy(test_client):
    client, _ = test_client
    h, _, _ = _setup(client, "ap5@lab.io")
    r = client.put(f"{API}/autopilot/policy", headers=h, json={"mode": "auto", "allowed": ["engage-counter-agent", "bogus"]})
    assert r.status_code == 200 and r.json()["allowed"] == ["engage-counter-agent"]
    assert client.put(f"{API}/autopilot/policy", json={"mode": "auto"}).status_code in (401, 403)

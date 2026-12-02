"""Four-eyes for sensitive platform changes: autopilot to auto, model activation, lowering approval requirements."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.db.models import ChangeRequest
from sqlalchemy import update

API = "/api/v1"


def _two_admins(client):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Four Eyes", "email": f"{uuid4().hex[:8]}@4e.io",
                                                     "password": "FourEyes!2026xx", "full_name": "First Admin"}).json()
    h1 = {"Authorization": f"Bearer {reg['access_token']}"}
    email2 = f"{uuid4().hex[:8]}@4e.io"
    client.post(f"{API}/tenants/users", headers=h1, json={"email": email2, "full_name": "Second Admin",
                                                           "password": "SecondAdmin!2026", "role": "administrator"})
    h2 = {"Authorization": "Bearer " + client.post(f"{API}/auth/login", json={"email": email2, "password": "SecondAdmin!2026"}).json()["access_token"]}
    return h1, h2


def _changes(client, h):
    return client.get(f"{API}/change-requests", headers=h).json()


def test_quorum_one_keeps_changes_immediate(test_client):
    client, _ = test_client
    h1, _ = _two_admins(client)
    r = client.put(f"{API}/autopilot/policy", headers=h1, json={"mode": "auto"})
    assert r.status_code == 200 and r.json()["mode"] == "auto" and "change_request" not in r.json()
    assert _changes(client, h1)["items"] == []


def test_autopilot_auto_waits_for_a_second_admin_and_then_applies(test_client):
    client, _ = test_client
    h1, h2 = _two_admins(client)
    assert client.put(f"{API}/approvals/policy", headers=h1, json={"platform": 2}).json()["required"]["platform"] == 2  # raising: immediate
    r = client.put(f"{API}/autopilot/policy", headers=h1, json={"mode": "auto", "daily_budget": 3})
    assert r.status_code == 202 and r.json()["mode"] == "off"
    cr = r.json()["change_request"]
    assert cr["status"] == "pending" and cr["approvals"] == 1 and cr["required"] == 2 and "Autopilot to auto" in cr["summary"]
    assert client.put(f"{API}/autopilot/policy", headers=h1, json={"mode": "auto"}).status_code == 409  # same change pending
    assert client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h1, json={"decision": "approved"}).status_code == 409
    done = client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h2, json={"decision": "approved"}).json()
    assert done["status"] == "executed" and done["approvals"] == 2
    pol = client.get(f"{API}/autopilot", headers=h1).json()["policy"]
    assert pol["mode"] == "auto" and pol["daily_budget"] == 3
    assert client.put(f"{API}/autopilot/policy", headers=h2, json={"mode": "off"}).status_code == 200  # safer direction: immediate


def test_lowering_the_bar_needs_another_admin_and_one_rejection_cancels(test_client):
    client, _ = test_client
    h1, h2 = _two_admins(client)
    client.put(f"{API}/approvals/policy", headers=h1, json={"high": 2, "critical": 2, "platform": 2})
    r = client.put(f"{API}/approvals/policy", headers=h1, json={"high": 1, "critical": 2, "platform": 1})
    assert r.status_code == 202 and r.json()["required"]["high"] == 2
    cr = r.json()["change_request"]
    assert "high 2→1" in cr["summary"] and "platform 2→1" in cr["summary"]
    rej = client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h2, json={"decision": "rejected", "comment": "no"}).json()
    assert rej["status"] == "rejected"
    assert client.get(f"{API}/approvals/policy", headers=h1).json()["required"]["high"] == 2
    assert client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h1, json={"decision": "approved"}).status_code == 409


def test_model_activation_is_gated_and_requests_expire(test_client):
    client, Session = test_client
    h1, h2 = _two_admins(client)
    client.put(f"{API}/approvals/policy", headers=h1, json={"platform": 2})
    m = client.post(f"{API}/learning/models", headers=h1, json={"include_synthetic": True, "synthetic_seeds": 4}).json()
    r = client.post(f"{API}/learning/models/{m['id']}/activate", headers=h1)
    assert r.status_code == 202 and r.json()["status"] == "candidate"
    cr = r.json()["change_request"]
    with Session() as db:
        db.execute(update(ChangeRequest).where(ChangeRequest.id == cr["id"]).values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        db.commit()
    assert _changes(client, h1)["items"][0]["status"] == "expired"
    assert client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h2, json={"decision": "approved"}).status_code == 409
    r2 = client.post(f"{API}/learning/models/{m['id']}/activate", headers=h1)  # a fresh request after expiry
    ok = client.post(f"{API}/change-requests/{r2.json()['change_request']['id']}/decide", headers=h2, json={"decision": "approved"}).json()
    assert ok["status"] == "executed" and client.get(f"{API}/learning", headers=h1).json()["active_model"] == m["version"]
    assert client.post(f"{API}/learning/models/{m['id']}/retire", headers=h1).status_code == 200  # safer: immediate


def test_requester_can_withdraw_and_quorum_cannot_exceed_admins(test_client):
    client, _ = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Solo", "email": f"{uuid4().hex[:8]}@solo.io",
                                                     "password": "SoloAdmin!2026xx", "full_name": "Only Admin"}).json()
    h = {"Authorization": f"Bearer {reg['access_token']}"}
    r = client.put(f"{API}/approvals/policy", headers=h, json={"platform": 2})
    assert r.status_code == 422 and "has 1" in r.json()["detail"]  # a lone admin cannot lock themselves out
    h1, h2 = _two_admins(client)
    client.put(f"{API}/approvals/policy", headers=h1, json={"platform": 2})
    cr = client.put(f"{API}/autopilot/policy", headers=h1, json={"mode": "auto"}).json()["change_request"]
    w = client.post(f"{API}/change-requests/{cr['id']}/decide", headers=h1, json={"decision": "rejected"}).json()
    assert w["status"] == "withdrawn"
    assert client.get(f"{API}/autopilot", headers=h1).json()["policy"]["mode"] == "off"


def test_unreachable_quorum_can_be_lowered_without_deadlock(test_client):
    client, Session = test_client
    h1, h2 = _two_admins(client)
    client.put(f"{API}/approvals/policy", headers=h1, json={"platform": 2})
    from app.db.models import User

    with Session() as db:  # the second administrator leaves
        db.query(User).filter(User.full_name == "Second Admin").update({"is_active": False})
        db.commit()
    r = client.put(f"{API}/approvals/policy", headers=h1, json={"platform": 1})
    assert r.status_code == 200 and r.json()["required"]["platform"] == 1

"""Refresh token rotation, reuse detection and logout revocation."""

API = "/api/v1"


def _register(client):
    r = client.post(
        f"{API}/auth/register",
        json={"tenant_name": "Refresh Lab", "email": "rt@refresh-lab.io", "password": "Vanguard!2026Secure", "full_name": "RT"},
    )
    assert r.status_code == 201
    return r.json()


def test_refresh_rotates_and_detects_reuse(test_client):
    client, _ = test_client
    first = _register(client)["refresh_token"]
    client.cookies.clear()

    r1 = client.post(f"{API}/auth/refresh", json={"refresh_token": first})
    assert r1.status_code == 200
    second = r1.json()["refresh_token"]
    assert second != first
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {r1.json()['access_token']}"})
    assert me.status_code == 200
    client.cookies.clear()

    # replaying the rotated token revokes the entire family
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": first}).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": second}).status_code == 401


def test_refresh_rejects_garbage_and_logout_revokes(test_client):
    client, _ = test_client
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": "nope"}).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={}).status_code == 401

    tok = _register(client)["refresh_token"]  # cookie jar now holds refresh cookie
    assert client.post(f"{API}/auth/logout").status_code == 200
    client.cookies.clear()
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": tok}).status_code == 401

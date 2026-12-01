"""Typed honeytokens: generation and credential fingerprinting at the sensor."""

import base64
import json

import pytest
from honeytokens import KINDS, credential_fingerprints, extract_candidates, fingerprint, generate


@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_is_unique_and_points_at_the_lure(kind):
    a, b = generate(kind, lure_url="http://lures.local/decoy/ledger"), generate(kind, lure_url="http://lures.local/decoy/ledger")
    assert a["secrets"] != b["secrets"] and all(len(s) >= 16 for s in a["secrets"])
    assert "lures.local" in a["snippet"]


def test_each_planting_route_is_found_in_a_raw_request():
    login, db, aws, jwt, api = (generate(k, lure_url="http://l/x") for k in ("login", "db_url", "aws_key", "jwt", "api_key"))
    basic = base64.b64encode(f"{login['fields']['username']}:{login['fields']['password']}".encode()).decode()
    cases = [
        ("/x/login", {"authorization": f"Basic {basic}"}, "", login["secrets"][0]),
        ("/x/login", {}, f"username=u&password={login['fields']['password']}", login["secrets"][0]),
        ("/x/query", {}, json.dumps({"conn": {"database_url": db["fields"]["database_url"]}}), db["secrets"][0]),
        ("/x/s3", {"x-amz-credential": aws["fields"]["access_key_id"] + "/2026/us-east-1"}, "", aws["secrets"][0]),
        ("/x/me", {"authorization": f"Bearer {jwt['fields']['token']}"}, "", jwt["secrets"][0]),
        ("/x/v1?api_key=" + api["fields"]["api_key"], {}, "", api["secrets"][0]),
        ("/x/v1", {"x-api-key": api["fields"]["api_key"]}, "", api["secrets"][0]),
    ]
    for path, headers, body, secret in cases:
        assert fingerprint(secret) in credential_fingerprints(path, headers, body), (path, headers, body)


def test_ordinary_requests_yield_nothing_and_output_is_bounded():
    assert extract_candidates("/products?page=2", {"accept": "text/html", "user-agent": "Mozilla/5.0"}, "q=shoes") == []
    many = {"items": [{"token": f"tok-{i:04d}-xxxxxxxx"} for i in range(200)]}
    assert len(credential_fingerprints("/", {}, json.dumps(many))) <= 40
    assert all(len(fp) == 64 for fp in credential_fingerprints("/", {"x-api-key": "abcdefgh12345678"}, ""))

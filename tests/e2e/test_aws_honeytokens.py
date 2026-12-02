"""Provider-native AWS honeytokens against a mock AWS: create, detect via CloudTrail, dedupe, revoke and clean up."""

import json
from urllib.parse import parse_qs

import httpx
from app.services import connector_dispatch

from tests.e2e.test_counter_agent_and_code_deception import API, _bootstrap


class FakeAws:
    def __init__(self):
        self.users, self.calls, self.events = {}, [], {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLECONNECT12/")
        host = request.url.host
        if host == "cloudtrail.us-east-1.amazonaws.com":
            body = json.loads(request.content)
            kid = body["LookupAttributes"][0]["AttributeValue"]
            return httpx.Response(200, json={"Events": self.events.get(kid, [])})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.calls.append(form["Action"])
        if form["Action"] == "GetCallerIdentity":
            return httpx.Response(200, text="<Arn>arn:aws:iam::111122223333:user/decoyntra</Arn><Account>111122223333</Account>")
        if form["Action"] == "CreateUser":
            assert form["Path"] == "/decoyntra/" and form["Tags.member.1.Value"] == "honeytoken"
            self.users[form["UserName"]] = None
            return httpx.Response(200, text="<CreateUserResult/>")
        if form["Action"] == "CreateAccessKey":
            kid = "AKIA" + str(len(self.users)).rjust(16, "Q")
            self.users[form["UserName"]] = kid
            return httpx.Response(200, text=f"<AccessKeyId>{kid}</AccessKeyId><SecretAccessKey>s3cr3t{kid}xxxxxxxxxxxxxxxxxx</SecretAccessKey>")
        if form["Action"] in ("DeleteAccessKey", "DeleteUser"):
            self.users.pop(form["UserName"], None) if form["Action"] == "DeleteUser" else None
            return httpx.Response(200, text="<ok/>")
        return httpx.Response(400, text="unexpected")


def test_aws_key_used_at_aws_is_detected_once_and_revocation_deletes_the_user(test_client, monkeypatch):
    client, _ = test_client
    aws = FakeAws()
    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(aws))
    h, _, lure = _bootstrap(client, "aws@lab.io")
    conn = client.post(f"{API}/connectors", headers=h, json={
        "connector_type": "aws", "name": "Honeytoken account", "config": {"access_key_id": "AKIAEXAMPLECONNECT12"},
        "secrets": {"secret_access_key": "connector-secret"}}).json()
    assert client.post(f"{API}/connectors/{conn['id']}/test", headers=h).json()["ok"]

    bad = client.post(f"{API}/honeytokens", headers=h, json={"kind": "aws_key", "provider": "aws", "connector_id": conn["id"],
                                                             "label": "CI bait", "planted_in": "x"})
    assert bad.status_code == 422  # needs a lure to file detections under
    made = client.post(f"{API}/honeytokens", headers=h, json={
        "kind": "aws_key", "provider": "aws", "connector_id": conn["id"], "lure_asset_id": lure["id"], "count": 2,
        "label": "CI bait", "planted_in": "GitHub Actions secrets / payments"}).json()["items"]
    assert len(made) == 2 and made[0]["provider"] == "aws" and "aws_access_key_id = AKIA" in made[0]["fields"]["snippet"]
    assert "connector_id" not in made[0]["fields"] and aws.calls.count("CreateUser") == 2

    kid = made[0]["fields"]["access_key_id"]
    aws.events[kid] = [{"EventId": "ev-1", "EventName": "GetCallerIdentity", "EventSource": "sts.amazonaws.com",
                        "CloudTrailEvent": json.dumps({"eventID": "ev-1", "eventTime": "2026-12-01T10:00:00Z", "awsRegion": "us-east-1",
                                                       "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.15"})},
                       {"EventId": "ev-2", "EventName": "ListBuckets", "EventSource": "s3.amazonaws.com",
                        "CloudTrailEvent": json.dumps({"eventID": "ev-2", "eventTime": "2026-12-01T10:00:05Z", "awsRegion": "us-east-1",
                                                       "sourceIPAddress": "198.51.100.7", "errorCode": "AccessDenied"})}]
    first = client.post(f"{API}/honeytokens/aws/check", headers=h).json()
    assert first["checked"] == 2 and first["events"] == 2 and first["alerts"] == 2
    again = client.post(f"{API}/honeytokens/aws/check", headers=h).json()
    assert again["events"] == 0  # deduplicated by CloudTrail event id

    alerts = [a for a in client.get(f"{API}/sentinel/alerts", headers=h).json() if a["rule_id"] == "SENTINEL-CANARY-004"]
    assert len(alerts) == 2 and alerts[0]["title"].endswith("at AWS")
    facts = " ".join(alerts[0]["observed_facts"] + alerts[1]["observed_facts"])
    assert "198.51.100.7" in facts and "ListBuckets" in facts and "AccessDenied" in facts
    t = next(x for x in client.get(f"{API}/honeytokens", headers=h).json()["items"] if x["id"] == made[0]["id"])
    assert t["status"] == "triggered" and t["last_reuse_ip"] == "198.51.100.7" and t["reuse_count"] == 2

    rev = client.post(f"{API}/honeytokens/{made[1]['id']}/revoke", headers=h).json()
    assert rev["provider_cleanup"] == "deleted" and "DeleteUser" in aws.calls and len(aws.users) == 1

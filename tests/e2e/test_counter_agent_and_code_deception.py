"""Counter-agent deception at the sensor, canary reuse correlation, GitHub deception-as-code, new connectors."""

import base64
import hashlib
import hmac
import json
import os

import httpx
import pytest
from app.core.config import settings
from app.services import connector_dispatch
from counter_agent import CANARY_RE
from fastapi.testclient import TestClient
from runtime import main as runtime_main
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry

API = "/api/v1"
SENSOR = {"X-Sensor-Token": "test-sensor-shared-secret"}
CTRL = {"X-Controller-Token": os.environ.get("CONTROLLER_TOKEN", "test-controller-token")}


@pytest.fixture()
def no_sleep(monkeypatch):
    monkeypatch.setattr(runtime_main, "TARPIT_SLEEP_SCALE", 0.0)


def _bootstrap(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "Counter Lab", "email": email,
                                                     "password": "CounterLab!2026x", "full_name": "SOC"})
    h = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    tid = reg.json()["user"]["tenant_id"]
    asset = client.post(f"{API}/mirage/assets", headers=h, json={"name": "Ledger lure", "template_id": "tpl-rest-ledger-api",
                                                                 "endpoint_path": "/decoy/ledger"}).json()
    client.post(f"{API}/mirage/assets/{asset['id']}/deploy", headers=h)
    return h, tid, asset


def _wire_runtime(client, tid, asset):
    async def forward(event):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json=event.model_dump(mode="json"))
        assert r.status_code == 202, r.text
        forward.results.append(r.json()["processing"])

    forward.results = []
    runtime_registry.custom_emitter = forward
    runtime_registry.sessions = runtime_main.SessionMemory()
    rt = TestClient(runtime_app)
    assert rt.post("/_internal/routes", headers=CTRL, json={
        "asset_id": asset["id"], "tenant_id": tid, "template_id": "tpl-rest-ledger-api", "endpoint_path": "/decoy/ledger",
        "counter_agent": asset["counter_agent"]}).status_code == 200
    return rt, forward


def test_agent_is_engaged_trapped_and_linked_across_sessions(test_client, no_sleep):
    client, _ = test_client
    h, tid, asset = _bootstrap(client, "ca1@lab.io")
    assert asset["counter_agent"]["mode"] == "engage"
    rt, fwd = _wire_runtime(client, tid, asset)
    agent = {"User-Agent": "artex-pentest/1.0", "X-Decoy-Session": "sess-agent-a"}

    # Human-looking traffic is never altered.
    human = rt.get("/decoy/ledger/nothing-here", headers={"User-Agent": "Mozilla/5.0", "X-Decoy-Session": "sess-human"})
    assert "_links" not in human.text and "dctk_" not in human.text

    # The agent gets a maze page (200 + links) with a session canary instead of a 404.
    maze = rt.get("/decoy/ledger/internal", headers=agent)
    assert maze.status_code == 200
    page = maze.json()
    assert page["_links"] and CANARY_RE.fullmatch(page["service_account"]["api_key"])
    canary = page["service_account"]["api_key"]
    # Deterministic: same session + path → same page and same canary.
    assert rt.get("/decoy/ledger/internal", headers=agent).json()["service_account"]["api_key"] == canary

    ev = client.get(f"{API}/telemetry/events?session_id=sess-agent-a", headers=h).json()[0]
    ca = ev["redacted_payload"]["counter_agent"]
    assert ca["engaged"] and {"maze", "canary", "tarpit"} <= set(ca["tactics"]) and ca["delay_ms"] > 0

    # A different session (new address/tooling) presents the harvested key → sessions are linked.
    rt.get("/decoy/ledger/v1/accounts", headers={"Authorization": f"Bearer {canary}", "X-Decoy-Session": "sess-other-b",
                                                 "User-Agent": "python-requests/2.31"})
    assert fwd.results[-1]["alert_id"]
    alerts = client.get(f"{API}/sentinel/alerts", headers=h).json()
    replay = next(a for a in alerts if a["session_id"] == "sess-other-b")
    assert replay["rule_id"] == "SENTINEL-CANARY-001" and replay["severity"] == "critical"
    replay_ev = client.get(f"{API}/telemetry/events?session_id=sess-other-b", headers=h).json()[0]
    assert replay_ev["source_metadata"]["headers"]["authorization"] == "[REDACTED_SECRET]"  # presented credential redacted

    canaries = client.get(f"{API}/intel/canaries?reused_only=true", headers=h).json()
    assert canaries[0]["reuse_count"] == 1 and canaries[0]["session_id"] == "sess-agent-a"
    summary = client.get(f"{API}/intel/counter-agent/summary", headers=h).json()
    assert summary["engaged_sessions"] == 1 and summary["maze_pages_served"] >= 2 and summary["canaries_reused"] == 1
    runtime_registry.custom_emitter = None


def test_observe_mode_never_alters_responses(test_client, no_sleep):
    client, _ = test_client
    h, tid, asset = _bootstrap(client, "ca2@lab.io")
    r = client.put(f"{API}/mirage/assets/{asset['id']}/counter-agent", headers=h, json={"mode": "observe"})
    assert r.status_code == 200 and r.json()["counter_agent"]["mode"] == "observe"
    asset["counter_agent"] = r.json()["counter_agent"]
    rt, _ = _wire_runtime(client, tid, asset)
    resp = rt.get("/decoy/ledger/internal", headers={"User-Agent": "artex-pentest/1.0", "X-Decoy-Session": "s"})
    assert "_links" not in resp.text and "dctk_" not in resp.text
    runtime_registry.custom_emitter = None


class FakeGitHub:
    def __init__(self):
        self.files: dict[str, str] = {}
        self.calls: list[tuple[str, str]] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        if p == "/user":
            return httpx.Response(200, json={"login": "sec-bot"})
        if p == "/repos/acme/payments":
            return httpx.Response(200, json={"default_branch": "main"})
        if p.startswith("/repos/acme/payments/git/ref/heads/"):
            return httpx.Response(200, json={"object": {"sha": "abc123"}})
        if p == "/repos/acme/payments/git/refs" and req.method == "POST":
            assert json.loads(req.content)["ref"].startswith("refs/heads/decoyntra/decoy-")
            return httpx.Response(201, json={})
        if p.startswith("/repos/acme/payments/contents/") and req.method == "PUT":
            body = json.loads(req.content)
            assert body["branch"].startswith("decoyntra/")  # never the default branch
            self.files[p.split("/contents/", 1)[1]] = base64.b64decode(body["content"]).decode()
            return httpx.Response(201, json={})
        if p == "/repos/acme/payments/pulls" and req.method == "POST":
            body = json.loads(req.content)
            assert body["base"] == "main" and "decoy" in body["body"].lower()
            return httpx.Response(201, json={"number": 42, "html_url": "https://github.com/acme/payments/pull/42"})
        if p == "/repos/acme/payments/pulls/42":
            return httpx.Response(200, json={"state": "closed", "merged": True})
        return httpx.Response(404, json={"message": "Not Found"})


def test_github_decoy_pr_and_repository_canary_detection(test_client, no_sleep, monkeypatch):
    client, _ = test_client
    gh = FakeGitHub()
    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(gh))
    h, tid, asset = _bootstrap(client, "gh@lab.io")
    conn = client.post(f"{API}/connectors", headers=h, json={"connector_type": "github", "name": "GitHub",
                                                              "config": {"owner": "acme"}, "secrets": {"token": "ghp_test"}}).json()
    assert client.post(f"{API}/connectors/{conn['id']}/test", headers=h).json()["ok"]

    preview = client.post(f"{API}/code-deception/preview", headers=h, json={
        "connector_id": conn["id"], "repository": "acme/payments", "kind": "env_file", "lure_asset_id": asset["id"]}).json()
    assert preview["path"] == ".env.staging" and "/decoy/ledger" in preview["content"]

    bad = client.post(f"{API}/code-deception/placements", headers=h, json={
        "connector_id": conn["id"], "repository": "acme/payments", "kind": "env_file", "path": ".github/workflows/x.yml",
        "lure_asset_id": asset["id"]})
    assert bad.status_code == 502 and "workflows" in bad.json()["detail"]

    placed = client.post(f"{API}/code-deception/placements", headers=h, json={
        "connector_id": conn["id"], "repository": "acme/payments", "kind": "env_file", "lure_asset_id": asset["id"]})
    assert placed.status_code == 201, placed.text
    p = placed.json()
    assert p["status"] == "pr_open" and p["pr_url"].endswith("/pull/42")
    planted = gh.files[".env.staging"]
    token = CANARY_RE.search(planted).group(0)

    assert client.post(f"{API}/code-deception/placements/{p['id']}/sync", headers=h).json()["status"] == "merged"

    # Someone (or some agent) lifts the key from the repo and tries it against the lure.
    rt, _ = _wire_runtime(client, tid, asset)
    rt.get("/decoy/ledger/v1/ledger/export", headers={"X-Api-Key": token, "X-Decoy-Session": "sess-leak"})
    alert = next(a for a in client.get(f"{API}/sentinel/alerts", headers=h).json() if a["session_id"] == "sess-leak")
    assert alert["rule_id"] == "SENTINEL-CANARY-002" and alert["risk_score"] == 99
    assert "github:acme/payments:.env.staging" in json.dumps(alert)
    assert client.get(f"{API}/code-deception/placements", headers=h).json()[0]["canary_uses"] == 1
    runtime_registry.custom_emitter = None


class Recorder:
    def __init__(self):
        self.reqs: list[httpx.Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.reqs.append(req)
        host, path = req.url.host, req.url.path
        if path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "falcon-tok"})
        if path.endswith("/rest/api/3/issue"):
            return httpx.Response(201, json={"key": "SEC-7"})
        if host == "api.cloudflare.com":
            return httpx.Response(200, json={"result": {"operation_id": "op-1"}})
        if host == "events.pagerduty.com":
            return httpx.Response(202, json={"status": "success"})
        return httpx.Response(200, json={"ok": True})

    def to(self, frag):
        return [r for r in self.reqs if frag in str(r.url)]


def test_notification_and_enforcement_connectors(test_client, monkeypatch):
    client, _ = test_client
    rec = Recorder()
    monkeypatch.setattr(connector_dispatch, "TRANSPORT_OVERRIDE", httpx.MockTransport(rec))
    monkeypatch.setattr(settings, "connector_dispatch_mode", "inline")
    h, tid, asset = _bootstrap(client, "conn@lab.io")

    def mk(t, cfg, sec, **kw):
        r = client.post(f"{API}/connectors", headers=h, json={"connector_type": t, "name": t, "config": cfg, "secrets": sec, **kw})
        assert r.status_code == 201, (t, r.text)
        return r.json()

    mk("slack", {}, {"webhook_url": "https://hooks.slack.com/services/T0/B0/xyz"})
    mk("teams", {}, {"webhook_url": "https://example.webhook.office.com/webhookb2/abc"})
    mk("pagerduty", {}, {"routing_key": "a" * 32})
    mk("jira", {"base_url": "https://acme.atlassian.net", "email": "soc@acme.io", "project_key": "SEC"}, {"api_token": "j"},
       min_severity="high")
    mk("webhook", {}, {"url": "https://hooks.acme.io/decoyntra", "signing_secret": "s3cret"})
    falcon = mk("crowdstrike_falcon", {"client_id": "cid", "action": "detect"}, {"client_secret": "cs"}, forward_alerts=False)
    cf = mk("cloudflare", {"account_id": "a" * 32, "list_id": "b" * 32}, {"api_token": "cf"}, forward_alerts=False)

    bad = client.post(f"{API}/connectors", headers=h, json={"connector_type": "slack", "name": "evil",
                                                            "secrets": {"webhook_url": "https://evil.example.com/hook"}})
    assert bad.status_code == 400

    r = client.post(f"{API}/ingest/events", headers=SENSOR, json={
        "tenant_id": tid, "sensor_id": "s", "asset_id": asset["id"], "session_id": "sess-x", "event_action": "http_get_/",
        "redacted_payload": {"method": "GET", "path": "/zzz-nonexistent-xyz123"},
        "source_metadata": {"user_agent": "artex-pentest/1.0", "source_ip": "203.0.113.66"}})
    assert r.status_code == 202

    slack = rec.to("hooks.slack.com")[0]
    assert "artex" in json.loads(slack.content)["text"]
    assert json.loads(rec.to("webhook.office.com")[0].content)["attachments"][0]["content"]["type"] == "AdaptiveCard"
    pd = json.loads(rec.to("events.pagerduty.com")[0].content)
    assert pd["payload"]["severity"] == "error" and pd["dedup_key"].startswith("decoyntra-")  # high -> error
    jira = json.loads(rec.to("/rest/api/3/issue")[0].content)
    assert jira["fields"]["project"]["key"] == "SEC" and "offensive-ai-agent" in jira["fields"]["labels"]
    wh = rec.to("hooks.acme.io")[0]
    expected = hmac.new(b"s3cret", wh.headers["x-decoyntra-timestamp"].encode() + b"." + wh.content, hashlib.sha256).hexdigest()
    assert wh.headers["x-decoyntra-signature"] == f"sha256={expected}"

    # Enforcement: push the addresses that actually attacked the lures.
    res = client.post(f"{API}/connectors/{cf['id']}/push-indicators", headers=h, json={"scope": "observed_attackers"}).json()
    assert res["ok"] and res["sent"] == 1
    assert json.loads(rec.to("rules/lists")[0].content)[0]["ip"] == "203.0.113.66"
    res = client.post(f"{API}/connectors/{falcon['id']}/push-indicators", headers=h, json={"scope": "observed_attackers"}).json()
    assert res["ok"]
    ioc = json.loads(rec.to("/iocs/entities/indicators/v1")[0].content)["indicators"][0]
    assert ioc["type"] == "ipv4" and ioc["value"] == "203.0.113.66" and ioc["action"] == "detect"


def test_websocket_accepts_subprotocol_token(test_client):
    client, _ = test_client
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "WS Lab", "email": "ws@lab.io",
                                                     "password": "WsLab!2026xyz", "full_name": "SOC"}).json()
    with client.websocket_connect("/ws/telemetry", subprotocols=["decoyntra.v1", f"bearer.{reg['access_token']}"]) as ws:
        assert ws.receive_json()["type"] == "connected"


def test_behaviour_profile_flags_unfingerprinted_agent_and_takes_feedback(test_client, monkeypatch):
    """An agent with a generic UA that follows maze links at LLM pace is flagged by behaviour, not by signature."""
    import time

    client, _ = test_client
    h, tid, asset = _bootstrap(client, "beh@lab.io")
    monkeypatch.setattr(runtime_main, "TARPIT_SLEEP_SCALE", 0.0)
    # T2 trigger so this lure engages on technique markers; the client itself carries no T1 literal.
    asset["counter_agent"] = client.put(f"{API}/mirage/assets/{asset['id']}/counter-agent", headers=h,
                                        json={"mode": "engage", "trigger_tier": "T2"}).json()["counter_agent"]
    rt, _ = _wire_runtime(client, tid, asset)
    hdr = {"User-Agent": "python-httpx/0.27", "X-Decoy-Session": "sess-quiet-agent",
           "X-Session-Token": "abc123"}  # T2 technique marker (shared by several tools) → engaged

    # Fake LLM think-time between steps by shifting sensor timestamps.
    real_event = runtime_main.DeceptionEvent
    clock = {"t": __import__("datetime").datetime.now(__import__("datetime").timezone.utc)}

    def stamped(**kw):
        clock["t"] += __import__("datetime").timedelta(seconds=6.5)
        return real_event(timestamp=clock["t"], **kw)

    monkeypatch.setattr(runtime_main, "DeceptionEvent", stamped)
    page = rt.get("/decoy/ledger/internal", headers=hdr).json()
    for link in page["_links"][:4]:
        nxt = rt.get(link["href"], headers=hdr).json()
        page = nxt if nxt.get("_links") else page
    time.sleep(0)

    sessions = {s["session_id"]: s for s in client.get(f"{API}/sentinel/sessions", headers=h).json()}
    prof = sessions["sess-quiet-agent"]["behavior"]
    assert prof["label"] == "llm_agent_likely", prof
    assert any(e["feature"] == "followed_link_count" for e in prof["evidence"])

    alerts = [a for a in client.get(f"{API}/sentinel/alerts", headers=h).json() if a["session_id"] == "sess-quiet-agent"]
    assert any(a["behavior"] and a["behavior"]["label"] == "llm_agent_likely" for a in alerts)
    assert all(a["recommended_adaptations"] for a in alerts)

    fb = client.post(f"{API}/sentinel/sessions/sess-quiet-agent/profile/feedback", headers=h,
                     json={"label": "llm_agent_likely", "note": "confirmed in lab"}).json()
    assert fb["analyst_label"] == "llm_agent_likely" and fb["label"] == "llm_agent_likely"
    summary = client.get(f"{API}/sentinel/behavior/summary", headers=h).json()
    assert summary["reviewed"] == 1 and summary["agreement"] == 1.0
    runtime_registry.custom_emitter = None

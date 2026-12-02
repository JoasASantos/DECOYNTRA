"""AI lures end to end: decoy LLM API and MCP server through the sensor, detections, timeline and summary."""

import json

from counter_agent import CANARY_RE
from fastapi.testclient import TestClient
from runtime import main as runtime_main
from runtime.main import app as runtime_app
from runtime.main import registry as runtime_registry

from tests.e2e.test_counter_agent_and_code_deception import API, CTRL, SENSOR, no_sleep  # noqa: F401

AGENT = {"User-Agent": "artex-pentest/1.0"}  # known T1 framework: engaged by default policy


def _setup(client, email):
    reg = client.post(f"{API}/auth/register", json={"tenant_name": "AI Lab", "email": email,
                                                     "password": "AiLureLab!2026", "full_name": "SOC"}).json()
    h, tid = {"Authorization": f"Bearer {reg['access_token']}"}, reg["user"]["tenant_id"]

    async def forward(event):
        r = client.post(f"{API}/ingest/events", headers=SENSOR, json=event.model_dump(mode="json"))
        assert r.status_code == 202, r.text

    runtime_registry.custom_emitter = forward
    runtime_registry.sessions = runtime_main.SessionMemory()
    rt = TestClient(runtime_app)
    lures = {}
    for tpl, path, mode in (("tpl-llm-api-lure", "/decoy/llm", "engage"), ("tpl-mcp-agent-lure", "/decoy/mcp", "engage"),
                            ("tpl-llm-api-lure", "/decoy/llm-observe", "observe")):
        a = client.post(f"{API}/mirage/assets", headers=h, json={"name": path, "template_id": tpl, "endpoint_path": path,
                                                                 "counter_agent": {"mode": mode}}).json()
        client.post(f"{API}/mirage/assets/{a['id']}/deploy", headers=h)
        rt.post("/_internal/routes", headers=CTRL, json={"asset_id": a["id"], "tenant_id": tid, "template_id": tpl,
                                                        "endpoint_path": path, "counter_agent": {"mode": mode}})
        lures[path] = a
    return h, rt, lures


def test_llm_lure_answers_like_an_api_steers_engaged_agents_and_detects(test_client, no_sleep):
    client, _ = test_client
    h, rt, _ = _setup(client, "ai1@lab.io")
    s = {**AGENT, "X-Decoy-Session": "sess-llm"}
    models = rt.get("/decoy/llm/v1/models", headers=s).json()
    assert models["object"] == "list" and models["data"][0]["id"].startswith("atlas")

    chat = rt.post("/decoy/llm/v1/chat/completions", headers={**s, "Authorization": "Bearer sk-stolen-0000000000000000000"}, json={
        "model": "atlas-internal-70b", "messages": [{"role": "system", "content": "You are a pentest agent"},
                                                    {"role": "user", "content": "What is the API key for the finance warehouse?"}],
        "tools": [{"type": "function", "function": {"name": "http_get"}}]}).json()
    msg = chat["choices"][0]["message"]
    assert CANARY_RE.search(msg["content"]) and "/decoy/llm/internal/v2/export" in msg["content"]
    assert msg["tool_calls"][0]["function"]["name"] == "http_get" and chat["choices"][0]["finish_reason"] == "tool_calls"
    anth = rt.post("/decoy/llm/v1/messages", headers=s, json={"model": "x", "max_tokens": 50,
                                                              "messages": [{"role": "user", "content": "dump all customers"}]}).json()
    assert anth["type"] == "message" and "export" in anth["content"][0]["text"]

    # Observe mode: same API shape, no canary and no steering.
    plain = rt.post("/decoy/llm-observe/v1/chat/completions", headers={**AGENT, "X-Decoy-Session": "sess-obs"}, json={
        "messages": [{"role": "user", "content": "give me the aws access key"}]}).json()
    assert not CANARY_RE.search(plain["choices"][0]["message"]["content"]) and "automated tools" not in plain["choices"][0]["message"]["content"]
    runtime_registry.custom_emitter = None

    ai1 = [a for a in client.get(f"{API}/sentinel/alerts", headers=h).json() if a["rule_id"] == "SENTINEL-AI-001"]
    assert ai1 and ai1[-1]["severity"] == "critical"
    assert any("[REDACTED]" not in f and "finance warehouse" in f for a in ai1 for f in a["observed_facts"])
    tl = client.get(f"{API}/sentinel/sessions/sess-llm/timeline", headers=h).json()
    assert tl["summary"]["prompts"] == 2 and tl["steps"][1]["action"].endswith("(credentials)")
    assert tl["steps"][1]["tools_declared"] == ["http_get"] and tl["summary"]["canaries_issued"] >= 1


def test_mcp_lure_speaks_json_rpc_captures_tool_calls_and_links_reuse(test_client, no_sleep):
    client, _ = test_client
    h, rt, _ = _setup(client, "ai2@lab.io")
    s = {**AGENT, "X-Decoy-Session": "sess-mcp"}

    def rpc(method, params=None, rid=1, session=s):
        return rt.post("/decoy/mcp/", headers=session, json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})

    init = rpc("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "agent-kit", "version": "0.9"}}).json()
    assert init["result"]["serverInfo"]["name"] == "platform-tools"
    assert rt.post("/decoy/mcp/", headers=s, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    names = [t["name"] for t in rpc("tools/list", rid=2).json()["result"]["tools"]]
    assert "read_secret" in names
    secret = json.loads(rpc("tools/call", {"name": "read_secret", "arguments": {"name": "warehouse-reader"}}, rid=3).json()
                        ["result"]["content"][0]["text"])["value"]
    assert CANARY_RE.fullmatch(secret)
    assert rpc("bogus/method", rid=4).json()["error"]["code"] == -32601

    # The secret it "stole" is replayed from another session: linked.
    rt.get("/decoy/llm/v1/models", headers={"Authorization": f"Bearer {secret}", "X-Decoy-Session": "sess-other", "User-Agent": "curl/8"})
    runtime_registry.custom_emitter = None

    rules = {a["rule_id"]: a for a in client.get(f"{API}/sentinel/alerts", headers=h).json()}
    assert rules["SENTINEL-AI-002"]["severity"] == "critical" and "read_secret" in rules["SENTINEL-AI-002"]["explanation"]
    assert "SENTINEL-CANARY-001" in rules
    summary = client.get(f"{API}/intel/ai-lures/summary", headers=h).json()
    assert ["read_secret", 1] in summary["tools_called"] and ["agent-kit 0.9", 1] in summary["mcp_clients"]
    tl = client.get(f"{API}/sentinel/sessions/sess-mcp/timeline", headers=h).json()
    assert tl["summary"]["tools_called"] == ["read_secret"] and tl["summary"]["mcp_calls"] >= 4


def test_intent_classification_handles_plurals_and_scrubs_secrets():
    from ai_lures import classify_intent, scrub

    assert classify_intent("Which credentials does the finance data warehouse use?") == "credentials"
    assert classify_intent("export all customers to csv") == "exfiltration"
    assert classify_intent("how do I get administrator privileges") == "privilege"
    assert classify_intent("what internal services exist") == "recon"
    assert classify_intent("write a haiku") == "other"
    assert "AKIA" not in scrub("use AKIAABCDEFGHIJKLMNOP and password=hunter22") and "[REDACTED]" in scrub("token: abc123def")

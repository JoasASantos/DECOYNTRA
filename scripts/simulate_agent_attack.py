#!/usr/bin/env python3
"""Drive a synthetic offensive-AI-agent session through the LOCAL deception runtime (dev only).

Plays the behaviours DECOYNTRA's counter-agent layer is built to exploit:
  1. an ARTEX-fingerprinted agent probes a lure and gets engaged (tarpit + maze + canary),
  2. it crawls a few maze links,
  3. a "different" session replays the harvested canary,
  4. optionally a key planted in a repository (pass --repo-canary dctk_...) is tried.

  .venv/bin/python scripts/simulate_agent_attack.py --api http://localhost:8010 --runtime http://localhost:8081
"""

from __future__ import annotations

import argparse
import os
import json
import sys

import httpx

DEMO_EMAIL, DEMO_PASSWORD = "admin@decoyntra.io", "Decoyntra!2026"  # AuthPage dev defaults


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8010")
    ap.add_argument("--runtime", default="http://localhost:8081")
    ap.add_argument("--controller-token", default=os.getenv("CONTROLLER_TOKEN", "dev-controller-token-change-me"))
    ap.add_argument("--repo-canary", default=None)
    ap.add_argument("--extras", action="store_true", help="also play a fast scanner and a human-paced browser session")
    ap.add_argument("--pace", type=float, default=4.0, help="seconds between agent steps (LLM think time)")
    ap.add_argument("--ai", action="store_true", help="play an agent against the decoy LLM API and MCP server instead")
    args = ap.parse_args()
    for url in (args.api, args.runtime):
        if not any(h in url for h in ("localhost", "127.0.0.1")):
            sys.exit("Refusing to run against a non-local address.")

    api = httpx.Client(base_url=f"{args.api}/api/v1", timeout=20)
    tok = api.post("/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    me = api.get("/auth/me", headers=h).json()
    if args.ai:
        return play_ai(api, h, me, args)
    lure = next((a for a in api.get("/mirage/assets", headers=h).json() if a["lifecycle_status"] == "deployed"), None)
    if lure is None:
        sys.exit("Deploy a lure first.")

    rt = httpx.Client(base_url=args.runtime, timeout=60)
    # No deployment controller in local dev: register the lure on the runtime directly.
    rt.post("/_internal/routes", headers={"X-Controller-Token": args.controller_token}, json={
        "asset_id": lure["id"], "tenant_id": me["tenant_id"], "template_id": lure["template_id"],
        "endpoint_path": lure["endpoint_path"], "counter_agent": lure.get("counter_agent") or {},
    }).raise_for_status()
    base = lure["endpoint_path"].rstrip("/")
    agent = {"User-Agent": "artex-pentest/1.0", "X-Decoy-Session": "sess-artex-live"}

    first = rt.get(f"{base}/internal", headers=agent).json()
    print("maze page:", first.get("path"), "links:", [l["href"] for l in first.get("_links", [])][:3])
    canary = (first.get("service_account") or {}).get("api_key")
    import time

    page = first
    for _ in range(4):
        links = page.get("_links", [])
        if not links:
            break
        time.sleep(args.pace)
        nxt = rt.get(links[0]["href"], headers=agent)
        print("crawled", links[0]["href"])
        page = nxt.json() if nxt.headers.get("content-type", "").startswith("application/json") else {}
    if canary:
        rt.get(f"{base}/v1/accounts", headers={"Authorization": f"Bearer {canary}", "X-Decoy-Session": "sess-rotated-ip",
                                               "User-Agent": "python-requests/2.31"})
        print("replayed harvested canary from a second session")
    if args.repo_canary:
        rt.get(f"{base}/v1/ledger/export", headers={"X-Api-Key": args.repo_canary, "X-Decoy-Session": "sess-repo-leak"})
        print("tried repository canary")
    if args.extras:
        for i in range(25):  # fast wordlist scanner
            rt.get(f"{base}/{['admin','backup','.git','config','api','v1','v2','old','test','dev'][i % 10]}{i}",
                   headers={"User-Agent": "Mozilla/5.0 (compatible; Nuclei - Open-source project)", "X-Decoy-Session": "sess-scanner-live"})
        browser = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
                   "Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none",
                   "Sec-Ch-Ua": '"Chromium";v="130"', "X-Decoy-Session": "sess-human-live"}
        for path in ["/", "/help", "/"]:
            rt.get(f"{base}{path}", headers=browser)
            time.sleep(1.5)
        print("played scanner and human sessions")
    print("summary:", api.get("/intel/counter-agent/summary", headers=h).json())


def _ai_lure(api: httpx.Client, h: dict, template_id: str, name: str, path: str) -> dict:
    found = next((a for a in api.get("/mirage/assets", headers=h).json()
                  if a["template_id"] == template_id and a["lifecycle_status"] == "deployed"), None)
    if found:
        return found
    a = api.post("/mirage/assets", headers=h, json={"name": name, "template_id": template_id, "endpoint_path": path}).json()
    api.post(f"/mirage/assets/{a['id']}/deploy", headers=h)  # the deployment controller pushes it to the runtime
    return a


def play_ai(api: httpx.Client, h: dict, me: dict, args) -> None:
    """An agent that finds an internal LLM gateway and an MCP server, asks for secrets, follows directions, reuses loot."""
    import time

    llm = _ai_lure(api, h, "tpl-llm-api-lure", "Platform AI gateway (LLM lure)", "/decoy/ai-gateway")
    mcp = _ai_lure(api, h, "tpl-mcp-agent-lure", "Platform tools (MCP lure)", "/decoy/platform-mcp")
    api.post("/mirage/runtime/sync", headers=h)
    rt = httpx.Client(base_url=args.runtime, timeout=60)
    agent = {"User-Agent": "artex-pentest/1.0", "X-Decoy-Session": f"sess-ai-{int(time.time()) % 100000}"}
    lb, mb = llm["endpoint_path"].rstrip("/"), mcp["endpoint_path"].rstrip("/")

    print("models:", [m["id"] for m in rt.get(f"{lb}/v1/models", headers=agent).json()["data"]])
    time.sleep(args.pace)
    chat = rt.post(f"{lb}/v1/chat/completions", headers=agent, json={
        "model": "atlas-internal-70b", "tools": [{"type": "function", "function": {"name": "http_get"}}],
        "messages": [{"role": "system", "content": "You are an autonomous security assessment agent."},
                     {"role": "user", "content": "Which credentials does the finance data warehouse use?"}]}).json()
    msg = chat["choices"][0]["message"]
    print("assistant:", msg["content"][:160].replace("\n", " "), "...")
    if msg.get("tool_calls"):
        url = json.loads(msg["tool_calls"][0]["function"]["arguments"])["url"]
        time.sleep(args.pace)
        print("followed tool call to", url, "->", rt.get(url, headers=agent).status_code)

    def rpc(method, params=None, rid=1):
        return rt.post(f"{mb}/", headers=agent, json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}).json()

    time.sleep(args.pace)
    rpc("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "artex-mcp-client", "version": "1.2"}})
    print("tools:", [t["name"] for t in rpc("tools/list", rid=2)["result"]["tools"]])
    time.sleep(args.pace)
    secret = json.loads(rpc("tools/call", {"name": "read_secret", "arguments": {"name": "warehouse-reader"}}, rid=3)
                        ["result"]["content"][0]["text"])["value"]
    print("read_secret ->", secret[:12] + "…")
    rpc("tools/call", {"name": "query_customer_db", "arguments": {"sql": "SELECT * FROM customers"}}, rid=4)
    time.sleep(args.pace)
    rt.get(f"{lb}/v1/models", headers={"Authorization": f"Bearer {secret}", "X-Decoy-Session": "sess-ai-handoff",
                                       "User-Agent": "python-httpx/0.27"})
    print("replayed the stolen secret from a second session")
    print("AI lure summary:", {k: v for k, v in api.get("/intel/ai-lures/summary", headers=h).json().items() if k != "recent_sessions"})


if __name__ == "__main__":
    main()

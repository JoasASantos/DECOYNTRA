#!/usr/bin/env python3
"""Mine request fingerprints for offensive harnesses from their own source code.

Input: the Offsec Harness Index (https://offsecharnesses.ai/data.json) and shallow clones of the harness repositories
that the signature catalog does not cover yet. Repositories are read as data only: nothing in them is executed.

What counts as a fingerprint (conservative on purpose: a bad T1 diverts a legitimate user at the edge):
  * T1 - a User-Agent literal, or a custom request header name, that carries the harness's own name;
  * T2 - a custom, non-browser, non-library User-Agent literal found in that harness only;
  * literals found in several harnesses are kept at T2 with every framework named;
  * browser-looking and library User-Agents, placeholders, and anything that matches a benign corpus are dropped.

Outputs (committed, loaded at runtime next to signatures.json):
  packages/agent-signatures/agent_signatures_data/harness_signatures.json
  packages/agent-signatures/agent_signatures_data/harnesses.json   index metadata + catalog coverage per harness

Usage:
  curl -sL https://offsecharnesses.ai/data.json -o /tmp/ohi.json
  # clone the repos into /tmp/repos/<owner>__<name> (shallow), then:
  python scripts/mine_harness_signatures.py --index /tmp/ohi.json --repos /tmp/repos
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "packages" / "agent-signatures" / "agent_signatures_data"
INDEX_URL = "https://offsecharnesses.ai"

CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".sh", ".ps1", ".cs",
            ".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".env.example", ".lua", ".swift", ".c", ".cpp", ".h"}
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", ".git", "third_party", "thirdparty", "site-packages", "venv", ".venv",
             "wordlists", "wordlist", "dicts", "dict", "fixtures", "testdata", "__pycache__", "target", "out", ".next", "docs",
             "examples", "test", "tests", "benchmarks", "assets", "static", "public"}
MAX_FILE = 600_000

UA_PATTERNS = [
    re.compile(r"""(?i)["']?user[-_ ]?agent["']?\s*[:=,]\s*[fbr]?["'`]([^"'`\n]{4,200})["'`]"""),
    re.compile(r"""(?i)(?:-A|--user-agent)\s+["']([^"'\n]{4,200})["']"""),
    re.compile(r"""(?i)\bUSER_AGENT\s*=\s*[fbr]?["']([^"'\n]{4,200})["']"""),
]
HEADER_RE = re.compile(r"""["'](X-[A-Za-z0-9][A-Za-z0-9-]{2,48})["']\s*[:,]""")
PLACEHOLDER = re.compile(r"\{[^}]*\}|%[sdv]|\$\{|\$[A-Za-z_]|\+\s*|<[^>]+>|\\")
GENERIC_UA = re.compile(
    r"^(mozilla/|opera/|safari/|python-requests|python-urllib|python-httpx|aiohttp|curl/|wget/|go-http-client|okhttp|axios|"
    r"node-fetch|undici|java/|apache-httpclient|libwww|httpie|postmanruntime|googlebot|bingbot|ruby|guzzle|dart|"
    r"rest-client|got |insomnia|scrapy|headlesschrome|chrome/|firefox/|edge/|msie|test|example|your|custom|my[ -_]|"
    r"default|agent$|bot$|nuclei|sqlmap|nmap|zgrab|masscan|wpscan|nikto|gobuster|ffuf|dirsearch|feroxbuster|httpx|"
    r"katana|subfinder|amass|burp|zap|openai|anthropic|claude|gpt|langchain|llama|ollama|mcp)", re.I)
GENERIC_TOKENS = {"agent", "agents", "pentest", "pentester", "security", "claude", "skill", "skills", "cyber", "scanner", "tool",
                  "tools", "hack", "hacker", "hacking", "team", "bounty", "open", "auto", "framework", "with", "for", "the",
                  "kali", "redteam", "model", "assistant", "context", "brain", "code", "codex", "strike", "audit", "vuln",
                  "hunter", "hunting", "web3", "ultra", "mcpservers", "awsome", "servers", "server", "community", "workshop",
                  "autonomous", "penetration", "testing", "recon", "osint", "exploit", "swarm"}
# UAs a harness only sends to its own infrastructure (updates, installers, CI, feeds, CVE lookups): never seen by a target.
SELF_INFRA = re.compile(
    r"update|install|release|star-history|contributor|docs|catalog|metrics|lookup|sync|feed|refresh|bootstrap|publisher|"
    r"artifact|weather|petdex|image-gen|reddit|rss|krea|comfyui|desktop|kanban|cron|dependency-guard|clawtributors|"
    r"installation-count|github|gh-read|mememaker|discord|feishu|duckduckgo|linkunderstanding|telegram|test|e2e|smoke|"
    r"qualification|debug|mihomo|hostd|codex-runner|cloudflared|cybench|xbow|ingestion|-cbh$|eval-oracle|control-ui|"
    r"actions|parallel|webhook|peer-dm|roomlink|local-models|local-runtime|setup|watcher|relay|executor-view|"
    r"security-review|osv-check|shared-metrics|azure-detect|debug-share|exploitdb|threatfeed|vulnintel|webresearch|"
    r"api-client|nuclei-installer|proxy|bridge|kit/|legacy|identity|tui-|status|monitor|gateway|ios|cfnetwork|\(macos|"
    r"\(darwin|\(linux", re.I)
# Everyday AI assistants that are also in the index: their fingerprints name the agent, not hostile intent.
GENERAL_AGENTS = {"OpenClaw", "Hermes Agent", "oh-my-claudecode"}
BENIGN = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "curl/8.4.0", "python-requests/2.32.3",
    "Go-http-client/1.1", "okhttp/4.12.0", "axios/1.7.2", "PostmanRuntime/7.39.0", "Wget/1.21.4",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "node-fetch/1.0", "Apache-HttpClient/4.5.14",
]


def tokens_for(name: str, repo: str | None) -> set[str]:
    words = set(re.findall(r"[a-z0-9]+", name.lower()))
    if repo:
        words |= set(re.findall(r"[a-z0-9]+", repo.rstrip("/").split("/")[-1].lower()))
        compact = re.sub(r"[^a-z0-9]", "", repo.rstrip("/").split("/")[-1].lower())
        if len(compact) >= 5:
            words.add(compact)
    compact_name = re.sub(r"[^a-z0-9]", "", name.lower())
    if len(compact_name) >= 5:
        words.add(compact_name)
    return {w for w in words if len(w) >= 4 and w not in GENERIC_TOKENS and not w.isdigit()}


def clean_literal(raw: str) -> str | None:
    """Cut at the first placeholder; keep a literal long enough to be a fingerprint."""
    m = PLACEHOLDER.search(raw)
    value = (raw[:m.start()] if m else raw).strip()
    return value if len(value) >= 6 else None


def files(repo: Path):
    for p in repo.rglob("*"):
        if any(part.lower() in SKIP_DIRS for part in p.relative_to(repo).parts[:-1]):
            continue
        if p.is_file() and (p.suffix.lower() in CODE_EXT or p.name.endswith(".env.example")) and p.stat().st_size <= MAX_FILE:
            yield p


def head(repo: Path) -> str:
    try:
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return "HEAD"


def mine_repo(repo: Path, url: str) -> list[dict[str, Any]]:
    sha = head(repo)
    found: list[dict[str, Any]] = []
    for f in files(repo):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = f.relative_to(repo).as_posix()
        for rx in UA_PATTERNS:
            for m in rx.finditer(text):
                value = clean_literal(m.group(1))
                if value:
                    line = text.count("\n", 0, m.start()) + 1
                    found.append({"kind": "UA", "value": value, "ref": f"{url}/blob/{sha}/{rel}#L{line}"})
        for m in HEADER_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            found.append({"kind": "HEADER", "value": m.group(1).lower(), "ref": f"{url}/blob/{sha}/{rel}#L{line}"})
    return found


def benign_hit(value: str, nocase: bool) -> bool:
    v = value.lower() if nocase else value
    return any(v in (b.lower() if nocase else b) for b in BENIGN)


def build(index: dict[str, Any], repos_dir: Path, existing_values: set[str]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    per_value: dict[tuple[str, str], dict[str, Any]] = {}
    harness_hits: dict[str, list[str]] = defaultdict(list)
    for h in index["harnesses"]:
        repo_url = (h.get("repo") or "").rstrip("/")
        if not repo_url.startswith("https://github.com/"):
            continue
        local = repos_dir / repo_url.removeprefix("https://github.com/").replace("/", "__")
        if not local.is_dir():
            continue
        toks = tokens_for(h["name"], repo_url)
        for c in mine_repo(local, repo_url):
            low = c["value"].lower()
            named = any(t in re.sub(r"[^a-z0-9]", "", low) or t in low for t in toks)
            if c["kind"] == "HEADER":
                if not named:
                    continue  # generic X- headers (X-Api-Key, X-Request-Id…) are not fingerprints
            elif GENERIC_UA.match(c["value"]) and not named:
                continue
            elif low.startswith("mozilla/") and not named:
                continue
            key = (c["kind"], low)
            entry = per_value.setdefault(key, {"kind": c["kind"], "value": c["value"], "frameworks": {}, "named": set()})
            entry["frameworks"].setdefault(h["name"], c["ref"])
            if named:
                entry["named"].add(h["name"])
    sigs: list[dict[str, Any]] = []
    for (kind, low), e in sorted(per_value.items()):
        if low in existing_values or benign_hit(e["value"], nocase=True):
            continue
        fws = sorted(e["frameworks"])
        if len(fws) != 1 or not e["named"]:
            continue  # not named after the tool, or shared: too weak to fingerprint anything
        if SELF_INFRA.search(low) or len(low) < 7 or not re.search(r"[a-z]{3}", low) or not re.match(r"[a-z0-9]", low):
            continue
        if kind == "HEADER" and fws[0] in GENERAL_AGENTS:
            continue  # internal headers between the assistant's own components
        general = fws[0] in GENERAL_AGENTS
        tier = "T2" if general else "T1"
        fw_slug = re.sub(r"[^a-z0-9]+", "-", fws[0].lower()).strip("-")
        sig_id = f"OHI-{fw_slug}-{len([s for s in sigs if s['id'].startswith(f'OHI-{fw_slug}-')]) + 1}"
        ua = kind == "UA"
        sigs.append({
            "id": sig_id, "source": "decoyntra/harness-mining", "framework": ",".join(fws), "tier": tier,
            "attribution": "framework" if tier == "T1" else "technique", "confidence": 0.9 if tier == "T1" else 0.7,
            "kind": kind, "mitre": ["T1595", "T1592"] if ua else ["T1595"],
            "field": "user_agent" if ua else "header_name", "op": "contains", "nocase": True, "value": low,
            "description": (f"{'User-Agent' if ua else 'Request header'} hard-coded in the source of {', '.join(fws)}"
                            + (" (general-purpose AI agent: identifies the agent, not hostile intent)" if general else "")),
            "stage": "fingerprint mined from source code (Offsec Harness Index)",
            "reference": e["frameworks"][fws[0]],
        })
        for fw in fws:
            harness_hits[fw].append(sig_id)
    return sigs, harness_hits


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", required=True, type=Path)
    ap.add_argument("--repos", required=True, type=Path)
    args = ap.parse_args()
    index = json.loads(args.index.read_text())
    catalog = json.loads((DATA / "signatures.json").read_text())
    existing = {s["value"].lower() for s in catalog["signatures"]}
    sigs, hits = build(index, args.repos, existing)

    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    catalog_fw: dict[str, int] = defaultdict(int)
    for s in catalog["signatures"] + sigs:
        for f in s["framework"].split(","):
            catalog_fw[norm(f)] += 1
    harnesses = []
    for h in index["harnesses"]:
        keys = {norm(h["name"])} | ({norm(h["repo"].rstrip("/").split("/")[-1])} if h.get("repo") else set())
        n = max((catalog_fw.get(k, 0) for k in keys), default=0)
        harnesses.append({
            "name": h["name"], "repo": h.get("repo"), "index_url": h.get("url"), "evidence": h.get("tier"),
            "description": h.get("description"), "uses": sorted({u["tag"] for u in h.get("uses") or []}),
            "actors": [a["name"] for a in h.get("actors") or []], "key_figure": h.get("key_figure"),
            "license": h.get("license"), "stars": h.get("stars"), "signatures": n,
        })
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (DATA / "harness_signatures.json").write_text(json.dumps({
        "generated_at": now, "count": len(sigs),
        "sources": [{"name": "decoyntra/harness-mining", "url": INDEX_URL,
                     "license": "fingerprints are short factual literals; each links to the file and commit it came from",
                     "index_reviewed": index.get("evidence_reviewed")}],
        "signatures": sigs}, indent=1) + "\n")
    (DATA / "harnesses.json").write_text(json.dumps({
        "generated_at": now, "source": INDEX_URL, "index_reviewed": index.get("evidence_reviewed"),
        "tiers": index.get("tiers"), "harnesses": harnesses}, indent=1) + "\n")
    covered = sum(1 for h in harnesses if h["signatures"])
    print(f"mined {len(sigs)} signatures ({sum(1 for s in sigs if s['tier'] == 'T1')} T1) for {len(hits)} harnesses; "
          f"index coverage {covered}/{len(harnesses)}")


if __name__ == "__main__":
    main()

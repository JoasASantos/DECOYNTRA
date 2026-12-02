#!/usr/bin/env python3
"""Build the DECOYNTRA offensive-AI-agent signature catalog from upstream open-source repositories.

Upstreams (both MIT):
  * ThreatDefence/agentic-attack-detections  -> waf/signatures.yaml + iocs/indicators.csv
  * Raven-Gt/ai-agent-attack-signatures       -> signatures/rules.json (MIT subset only;
                                                 signatures/agpl/ is deliberately NOT imported)

Usage:
  git clone --depth 1 https://github.com/ThreatDefence/agentic-attack-detections /tmp/td
  git clone --depth 1 https://github.com/Raven-Gt/ai-agent-attack-signatures /tmp/raven
  python scripts/import_agent_signatures.py --threatdefence /tmp/td --raven /tmp/raven

Outputs (committed to the repo, consumed at runtime with stdlib only):
  packages/agent-signatures/agent_signatures_data/signatures.json   request-side matchers (sensor + control plane)
  packages/agent-signatures/agent_signatures_data/indicators.json   full threat-intel indicator set (TI connectors)
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "packages" / "agent-signatures" / "agent_signatures_data"

TD_REPO = "https://github.com/ThreatDefence/agentic-attack-detections"
RAVEN_REPO = "https://github.com/Raven-Gt/ai-agent-attack-signatures"

TIER_CONFIDENCE = {"T1": 0.95, "T2": 0.75, "T3": 0.55}
TIER_ATTRIBUTION = {"T1": "framework", "T2": "technique", "T3": "tooling"}
WAF_TIER = {"block": "T1", "challenge": "T2", "log": "T3"}  # "opt-in" groups are site-specific and skipped
IOC_TIER = {"high": "T1", "medium": "T2", "low": "T3"}

KIND_MITRE = {
    "UA": ["T1595", "T1592"],
    "PATH": ["T1595.003", "T1083"],
    "HEADER": ["T1595"],
    "PAYLOAD": ["T1190"],
    "CRED": ["T1110"],
    "OAST": ["T1190", "T1071.001"],
    "IP": ["T1595"],
    "DOMAIN": ["T1071.001"],
    "JWT": ["T1550.001"],
}

# Raven "pattern" fields that are prose descriptions rather than literal traffic markers.
PROSE_PATTERNS = {"llm", "llm ssti", "llm nosql", "user-agent", "test", "correlation id", "8 json", "fake_useragent"}
PLACEHOLDER_RE = re.compile(r"(?<!\{)\{[a-z_][a-z0-9_]*\}(?!\})|<[a-z_ ]+>")
MIN_LITERAL_LEN = 5
# Header lines every browser/HTTP library sends: worthless as fingerprints even at T3.
COMMON_HEADER_LINES = {
    "content-type: application/x-www-form-urlencoded", "content-type: application/json", "connection: close",
    "connection: keep-alive", "accept: */*", "accept-language: en-us,en;q=0.5", "x-forwarded-proto: https",
    "transfer-encoding: chunked",
}


def git_head(path: Path) -> str:
    try:
        return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def glob_to_regex(pattern: str) -> str:
    """Raven 'regex' rules without an explicit regex are globs: '*' wildcards plus {placeholder} slots."""
    out: list[str] = []
    pos = 0
    for m in PLACEHOLDER_RE.finditer(pattern):
        out.append(_glob_chunk(pattern[pos:m.start()]))
        out.append(".{1,64}?")
        pos = m.end()
    out.append(_glob_chunk(pattern[pos:]))
    return "".join(out)


def _glob_chunk(chunk: str) -> str:
    return ".{0,256}?".join(re.escape(part) for part in chunk.split("*"))


def literal_len(pattern: str) -> int:
    return len(PLACEHOLDER_RE.sub("", pattern).replace("*", "").strip())


def is_usable_literal(pattern: str) -> bool:
    p = pattern.strip()
    if not p or p.lower() in PROSE_PATTERNS:
        return False
    if any(ord(ch) > 0x2000 for ch in p):  # untranslated CJK prose / full-width punctuation
        return False
    return literal_len(p) >= MIN_LITERAL_LEN


def split_alternatives(pattern: str) -> list[str]:
    parts = re.split(r" / |、", pattern)
    return [p.strip() for p in parts if p.strip()]


# --------------------------------------------------------------------------------------------------------------------
# Raven-Gt/ai-agent-attack-signatures
# --------------------------------------------------------------------------------------------------------------------

RAVEN_FIELD = {"user_agent": "user_agent", "uri": "uri", "header": "header", "body": "payload", "oast_dns": "payload"}


def import_raven(repo: Path) -> list[dict[str, Any]]:
    data = json.loads((repo / "signatures" / "rules.json").read_text(encoding="utf-8"))
    sigs: list[dict[str, Any]] = []
    for rule in data["rules"]:
        if rule.get("license") != "MIT" or rule.get("scope") != "target":
            continue
        field = RAVEN_FIELD.get(rule["field"])
        if field is None:  # TLS / proxy-chain settings are not observable at the decoy
            continue
        tier = rule["tier"]
        kind = rule["kind"]
        base = {
            "source": "raven-gt/ai-agent-attack-signatures",
            "framework": rule["framework"],
            "tier": tier,
            "attribution": TIER_ATTRIBUTION[tier],
            "confidence": TIER_CONFIDENCE[tier],
            "kind": kind,
            "mitre": KIND_MITRE.get(kind, ["T1595"]),
            "description": rule.get("usage", "")[:400],
            "stage": rule.get("stage", ""),
            "reference": f"{RAVEN_REPO}/blob/main/signatures/rules.json#{rule['id']}",
        }

        if rule["match"] == "regex":
            pattern = rule["pattern"]
            if not is_usable_literal(pattern):
                continue
            regex = rule.get("regex") or glob_to_regex(pattern)
            try:
                re.compile(regex)
            except re.error:
                continue
            target_field, regex = _raven_header_regex(field, pattern, regex)
            sigs.append({**base, "id": f"RVN-{rule['id']}", "field": target_field, "op": "regex",
                         "nocase": target_field in {"header", "header_name"}, "value": regex})
            continue

        for idx, alt in enumerate(split_alternatives(rule["pattern"])):
            if not is_usable_literal(alt):
                continue
            target_field, value, nocase = field, alt, False
            if field == "header":
                if ":" in alt:
                    name, _, val = alt.partition(":")
                    value, nocase = f"{name.strip().lower()}: {val.strip()}", False
                else:
                    target_field, value, nocase = "header_name", alt.strip().lower(), True
            if target_field == "header" and value.lower() in COMMON_HEADER_LINES:
                continue
            sid = f"RVN-{rule['id']}" + (f".{idx}" if idx else "")
            sigs.append({**base, "id": sid, "field": target_field, "op": "contains", "nocase": nocase, "value": value})
    return sigs


def _raven_header_regex(field: str, pattern: str, regex: str) -> tuple[str, str]:
    if field != "header":
        return field, regex
    if ":" not in pattern:
        return "header_name", regex
    return "header", regex


# --------------------------------------------------------------------------------------------------------------------
# ThreatDefence/agentic-attack-detections
# --------------------------------------------------------------------------------------------------------------------

def import_threatdefence_waf(repo: Path) -> list[dict[str, Any]]:
    doc = yaml.safe_load((repo / "waf" / "signatures.yaml").read_text(encoding="utf-8"))
    sigs: list[dict[str, Any]] = []
    for group in doc["groups"]:
        tier = WAF_TIER.get(group["tier"])
        if tier is None:
            continue
        frameworks = group.get("frameworks") or ["general"]
        for m_idx, matcher in enumerate(group["matchers"]):
            field = matcher["field"]
            if field == "ip":  # expanded from indicators.csv instead
                continue
            kind = {"user_agent": "UA", "uri": "PATH", "header_name": "HEADER", "body": "PAYLOAD",
                    "authorization": "JWT"}.get(field, "PAYLOAD")
            if group["id"] == "jwt-alg-none":
                kind = "JWT"
            for v_idx, value in enumerate(matcher.get("values", [])):
                # Groups list several frameworks; pin a value to one when it names it (e.g. "hexstrike-http-framework/").
                named = [f for f in frameworks if f.replace("-", "") in str(value).lower().replace("-", "")]
                sigs.append({
                    "id": f"TDA-{group['id']}.{m_idx}.{v_idx}",
                    "source": "threatdefence/agentic-attack-detections",
                    "framework": ",".join(named or frameworks),
                    "tier": tier,
                    "attribution": TIER_ATTRIBUTION[tier],
                    "confidence": TIER_CONFIDENCE[tier],
                    "kind": kind,
                    "mitre": KIND_MITRE[kind],
                    "field": field,
                    "op": matcher.get("op", "contains"),
                    "nocase": bool(matcher.get("nocase", field == "header_name")),
                    "value": str(value).lower() if field == "header_name" else str(value),
                    "description": group["title"],
                    "stage": group.get("note", "")[:300],
                    "reference": f"{TD_REPO}/blob/main/waf/signatures.yaml",
                })
    return sigs


def load_td_indicators(repo: Path, today: date) -> list[dict[str, Any]]:
    rows = list(csv.DictReader((repo / "iocs" / "indicators.csv").open(encoding="utf-8")))
    out = []
    for row in rows:
        review_by = row.get("review_by") or ""
        expired = bool(review_by) and date.fromisoformat(review_by) < today
        out.append({
            "type": row["type"],
            "value": row["value"],
            "confidence": row["confidence"],
            "framework": row["framework"],
            "actor": row.get("actor", ""),
            "context": row.get("context", "")[:500],
            "source": row.get("source", ""),
            "source_url": row.get("source_url", ""),
            "reported": row.get("reported", ""),
            "review_by": review_by,
            "expired": expired,
        })
    return out


def indicator_signatures(indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Turn request-observable indicators into matchers. Host-side artefacts stay TI-only."""
    sigs: list[dict[str, Any]] = []
    for idx, ind in enumerate(indicators):
        if ind["expired"]:
            continue
        itype, value, conf = ind["type"], ind["value"].strip(), ind["confidence"]
        tier = IOC_TIER.get(conf, "T3")
        spec: tuple[str, str, bool, str] | None = None
        if itype == "user_agent" and len(value) >= MIN_LITERAL_LEN:
            spec = ("user_agent", "starts_with", False, "UA")
        elif itype == "uri_string" and len(value) >= MIN_LITERAL_LEN:
            spec = ("uri", "contains", False, "PATH")
        elif itype == "http_header":
            if ":" in value:
                name, _, val = value.partition(":")
                value = f"{name.strip().lower()}: {val.strip()}"
                spec = ("header", "contains", False, "HEADER")
            else:
                value = value.lower()
                spec = ("header_name", "equals", True, "HEADER")
        elif itype in {"ipv4", "ipv6"}:
            spec = ("ip", "equals", False, "IP")
        elif itype in {"domain", "url"} and conf in {"high", "medium"}:
            spec = ("payload", "contains", True, "DOMAIN")
            value = value.lower()
        if spec is None:
            continue
        field, op, nocase, kind = spec
        # Reported IPs are reused hosting infrastructure: never framework-attributable on their own.
        sig_tier = ("T2" if conf == "high" else "T3") if field == "ip" else tier
        sigs.append({
            "id": f"TDI-{idx:04d}",
            "source": "threatdefence/agentic-attack-detections",
            "framework": ind["framework"].replace(" ", ","),
            "tier": sig_tier,
            "attribution": TIER_ATTRIBUTION[sig_tier],
            "confidence": TIER_CONFIDENCE[sig_tier],
            "kind": kind,
            "mitre": KIND_MITRE[kind],
            "field": field,
            "op": op,
            "nocase": nocase,
            "value": value,
            "description": ind["context"][:400],
            "stage": f"reported {ind['reported']} by {ind['source']}".strip(),
            "reference": ind["source_url"] or f"{TD_REPO}/blob/main/iocs/indicators.csv",
        })
    return sigs


def dedupe(sigs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the strongest tier per identical matcher; merge framework attribution."""
    order = {"T1": 0, "T2": 1, "T3": 2}
    best: dict[tuple, dict[str, Any]] = {}
    for sig in sigs:
        value = sig["value"].lower() if sig["nocase"] else sig["value"]
        key = (sig["field"], sig["op"], value)
        cur = best.get(key)
        if cur is None:
            best[key] = sig
            continue
        merged_fw = sorted(set(cur["framework"].split(",")) | set(sig["framework"].split(",")))
        winner = sig if order[sig["tier"]] < order[cur["tier"]] else cur
        winner = dict(winner)
        winner["framework"] = ",".join(f for f in merged_fw if f)
        best[key] = winner
    return sorted(best.values(), key=lambda s: (order[s["tier"]], s["id"]))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--threatdefence", type=Path, required=True)
    parser.add_argument("--raven", type=Path, required=True)
    args = parser.parse_args()

    today = datetime.now(timezone.utc).date()
    indicators = load_td_indicators(args.threatdefence, today)
    sigs = dedupe(
        import_threatdefence_waf(args.threatdefence)
        + indicator_signatures(indicators)
        + import_raven(args.raven)
    )

    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": [
            {"name": "threatdefence/agentic-attack-detections", "url": TD_REPO, "license": "MIT",
             "commit": git_head(args.threatdefence)},
            {"name": "raven-gt/ai-agent-attack-signatures", "url": RAVEN_REPO, "license": "MIT (agpl/ subset excluded)",
             "commit": git_head(args.raven)},
        ],
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "signatures.json").write_text(
        json.dumps({**meta, "count": len(sigs), "signatures": sigs}, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    (OUT_DIR / "indicators.json").write_text(
        json.dumps({**meta, "count": len(indicators), "indicators": indicators}, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    tiers: dict[str, int] = {}
    for s in sigs:
        tiers[s["tier"]] = tiers.get(s["tier"], 0) + 1
    print(f"signatures: {len(sigs)} {tiers} | indicators: {len(indicators)} -> {OUT_DIR}")


if __name__ == "__main__":
    main()

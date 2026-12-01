"""STIX 2.1 rendering of the offensive-AI-agent catalog (deterministic IDs so TAXII consumers can dedupe)."""

from __future__ import annotations

import re
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from agent_signatures import Signature, SignatureCatalog

DECOYNTRA_NS = uuid5(NAMESPACE_URL, "https://decoyntra.io/stix")
IDENTITY_ID = f"identity--{uuid5(DECOYNTRA_NS, 'identity:decoyntra')}"
CATALOG_EPOCH = "2026-01-01T00:00:00.000Z"
TIER_CONFIDENCE = {"T1": 95, "T2": 75, "T3": 50}


def _sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid5(DECOYNTRA_NS, f'{kind}:{key}')}"


def _q(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _regex_for(sig: Signature) -> str:
    if sig.op == "regex":
        body = sig.value
    elif sig.op == "starts_with":
        body = "^" + re.escape(sig.value)
    elif sig.op == "equals":
        body = "^" + re.escape(sig.value) + "$"
    else:
        body = re.escape(sig.value)
    return ("(?i)" + body) if sig.nocase else body


def signature_pattern(sig: Signature) -> str | None:
    http = "network-traffic:extensions.'http-request-ext'"
    if sig.field == "ip":
        kind = "ipv6-addr" if ":" in sig.value else "ipv4-addr"
        return f"[{kind}:value = '{_q(sig.value)}']"
    if sig.field == "user_agent":
        if sig.op in {"equals"}:
            return f"[{http}.request_header.'User-Agent' = '{_q(sig.value)}']"
        return f"[{http}.request_header.'User-Agent' MATCHES '{_q(_regex_for(sig))}']"
    if sig.field == "uri":
        return f"[{http}.request_value MATCHES '{_q(_regex_for(sig))}']"
    if sig.field == "header_name" and re.fullmatch(r"[a-z0-9\-_]{1,80}", sig.value):
        return f"[{http}.request_header.'{sig.value}' MATCHES '.*']"
    if sig.field == "header" and ":" in sig.value and sig.op != "regex":
        name, _, val = sig.value.partition(":")
        if re.fullmatch(r"[a-z0-9\-_]{1,80}", name.strip()):
            return f"[{http}.request_header.'{name.strip()}' MATCHES '{_q(re.escape(val.strip()))}']"
    if sig.field == "authorization":
        return f"[{http}.request_header.'Authorization' MATCHES '{_q(_regex_for(sig))}']"
    if sig.field in {"payload", "body", "header"}:
        return f"[artifact:payload_bin MATCHES '{_q(_regex_for(sig))}']"
    return None


def catalog_to_stix(catalog: SignatureCatalog, tiers: set[str] | None = None,
                    limit: int | None = None) -> list[dict[str, Any]]:
    """Identity + one `tool` per framework + `indicator` per signature + `indicates` relationships."""
    objects: list[dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": IDENTITY_ID, "created": CATALOG_EPOCH,
        "modified": CATALOG_EPOCH, "name": "DECOYNTRA Adaptive Cyber Deception Platform", "identity_class": "system",
    }]
    tools: dict[str, str] = {}
    count = 0
    for sig in catalog.signatures:
        if tiers and sig.tier not in tiers:
            continue
        pattern = signature_pattern(sig)
        if pattern is None:
            continue
        ind_id = _sid("indicator", sig.id)
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id, "created": CATALOG_EPOCH,
            "modified": CATALOG_EPOCH, "created_by_ref": IDENTITY_ID,
            "name": f"{sig.id} [{sig.tier}] {', '.join(sig.frameworks)} {sig.field}",
            "description": sig.description[:1000], "indicator_types": ["malicious-activity", "attribution"],
            "pattern": pattern, "pattern_type": "stix", "valid_from": CATALOG_EPOCH,
            "confidence": TIER_CONFIDENCE.get(sig.tier, 50),
            "labels": ["offensive-ai-agent", f"tier-{sig.tier.lower()}", sig.attribution],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "reconnaissance"}],
            # Custom (x_) property: the original literal, so non-regex consumers (MISP, watchlists) keep fidelity.
            "x_decoyntra_match": {"field": sig.field, "op": sig.op, "value": sig.value, "kind": sig.kind,
                                  "tier": sig.tier, "frameworks": sig.frameworks},
            "external_references": [{"source_name": sig.source, "url": sig.reference, "external_id": sig.id}]
            + [{"source_name": "mitre-attack", "external_id": t} for t in sig.mitre],
        })
        for fw in sig.frameworks:
            if fw not in tools:
                tools[fw] = _sid("tool", fw)
                objects.append({
                    "type": "tool", "spec_version": "2.1", "id": tools[fw], "created": CATALOG_EPOCH,
                    "modified": CATALOG_EPOCH, "created_by_ref": IDENTITY_ID, "name": fw,
                    "tool_types": ["exploitation", "network-capture"], "labels": ["offensive-ai-agent"],
                })
            if sig.tier == "T1" or len(sig.frameworks) == 1:
                objects.append({
                    "type": "relationship", "spec_version": "2.1", "id": _sid("relationship", f"{sig.id}->{fw}"),
                    "created": CATALOG_EPOCH, "modified": CATALOG_EPOCH, "relationship_type": "indicates",
                    "source_ref": ind_id, "target_ref": tools[fw],
                })
        count += 1
        if limit and count >= limit:
            break
    return objects


def tenant_indicators_to_stix(tenant_id: str, indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tenant-observed indicators (HUNT records) with deterministic IDs per (tenant, type, value)."""
    objects: list[dict[str, Any]] = []
    for ind in indicators:
        itype, value = str(ind.get("indicator_type", "")), str(ind.get("value", ""))
        pattern = {
            "ipv4": f"[ipv4-addr:value = '{_q(value)}']",
            "ipv6": f"[ipv6-addr:value = '{_q(value)}']",
            "domain": f"[domain-name:value = '{_q(value)}']",
            "url": f"[url:value = '{_q(value)}']",
            "user_agent": f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{_q(value)}']",
            "sha256": f"[file:hashes.'SHA-256' = '{_q(value)}']",
            "md5": f"[file:hashes.MD5 = '{_q(value)}']",
        }.get(itype)
        if pattern is None:
            continue
        created = str(ind.get("created_at") or CATALOG_EPOCH)
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": _sid("indicator", f"{tenant_id}:{itype}:{value}"),
            "created": created, "modified": created, "created_by_ref": IDENTITY_ID,
            "name": f"DECOYNTRA {ind.get('source', 'deception')} {itype}: {value}"[:250],
            "description": str(ind.get("notes", ""))[:1000], "indicator_types": ["malicious-activity"],
            "pattern": pattern, "pattern_type": "stix", "valid_from": created,
            "confidence": int(float(ind.get("confidence", 0.7)) * 100), "labels": ["deception-telemetry"],
        })
    return objects

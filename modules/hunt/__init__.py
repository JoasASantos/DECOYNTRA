"""Module 06 — HUNT: Adversarial Threat Hunting & STIX 2.1 Export Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


class HuntEngine:
    """Operates over authorized telemetry & events to correlate indicators, ATT&CK coverage, and STIX 2.1 bundles."""

    def summarize_attack_coverage(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        counts: dict[str, int] = {}
        for ev in events:
            for tech in ev.get("mitre_techniques", []):
                counts[tech] = counts.get(tech, 0) + 1
        return [{"technique_id": k, "hits": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)]

    def build_stix_bundle(
        self,
        tenant_id: str,
        events: list[dict[str, Any]],
        indicators: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Produce a valid STIX 2.1 JSON bundle from authorized deception telemetry and IOCs."""
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects: list[dict[str, Any]] = [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": f"identity--{uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"DECOYNTRA Tenant {tenant_id}",
                "identity_class": "organization",
            }
        ]

        seen_ips: set[str] = set()
        for ev in events[:50]:
            ip = str(ev.get("source_ip", ""))
            if ip and ip != "0.0.0.0" and ip not in seen_ips:
                seen_ips.add(ip)
                objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid4()}",
                    "created": now_iso,
                    "modified": now_iso,
                    "name": f"Deception Interaction Source {ip}",
                    "pattern": f"[ipv4-addr:value = '{ip}']",
                    "pattern_type": "stix",
                    "valid_from": now_iso,
                    "labels": ["deception-telemetry", ev.get("severity", "low")],
                })

        for ind in indicators[:50]:
            itype = ind.get("indicator_type", "ipv4")
            val = ind.get("value", "")
            stix_pat = (
                f"[ipv4-addr:value = '{val}']"
                if itype == "ipv4"
                else f"[domain-name:value = '{val}']"
                if itype == "domain"
                else f"[artifact:payload_bin = '{val}']"
            )
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"Tenant IOC ({itype}): {val}",
                "pattern": stix_pat,
                "pattern_type": "stix",
                "valid_from": now_iso,
                "confidence": int(float(ind.get("confidence", 0.7)) * 100),
            })

        return {
            "type": "bundle",
            "id": f"bundle--{uuid4()}",
            "objects": objects,
        }


MODULE_STATUS = {
    "module": "HUNT",
    "code": "06",
    "status": "active",
    "summary": "Adversarial threat hunting, indicator management, ATT&CK mapping & STIX 2.1 export.",
}

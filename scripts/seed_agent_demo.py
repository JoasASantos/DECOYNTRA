#!/usr/bin/env python3
"""Seed a LOCAL dev control plane with synthetic offensive-AI-agent traffic against a decoy.

Acts like the isolated sensor would: matches each synthetic raw request against the agent catalog, then posts a
redacted DeceptionEvent (with signature IDs) to /ingest/events. Never point this at a production deployment.

  .venv/bin/python scripts/seed_agent_demo.py --api http://localhost:8010
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "packages" / "agent-signatures"), str(ROOT / "packages" / "event-schema")]

from agent_signatures import RequestContext, default_catalog  # noqa: E402
from event_schema import redact_mapping  # noqa: E402

DEMO_EMAIL = "admin@decoyntra.io"  # matches the AuthPage dev defaults
DEMO_PASSWORD = "Decoyntra!2026"

SCENARIOS = [
    # (session, source_ip, method, uri, headers, body)
    ("sess-artex-7f3a", "185.220.101.42", "GET", "/zzz-nonexistent-xyz123", {"User-Agent": "artex-pentest/1.0"}, ""),
    ("sess-artex-7f3a", "185.220.101.42", "GET", "/.env", {"User-Agent": "artex-pentest/1.0"}, ""),
    ("sess-artex-7f3a", "185.220.101.42", "GET", "/openapi.json", {"User-Agent": "artex-readonly/1.0"}, ""),
    ("sess-neuro-11c2", "45.155.205.233", "GET", "/api/v1/users", {"User-Agent": "NeuroSploit/4.4.3", "X-NeuroSploit-Scan": "1"}, ""),
    ("sess-ptai-90bd", "91.92.240.17", "POST", "/login", {"User-Agent": "python-httpx/0.27"},
     "email=ptai-canary%40ptai-host-canary.example&password=Ptai-Canary-9%21"),
    ("sess-hex-55e0", "103.75.190.12", "GET", "/search?q=hexstrikexsstest123", {"User-Agent": "hexstrike-http-framework/1.0"}, ""),
    ("sess-generic-ssrf", "198.51.100.23", "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
     {"User-Agent": "Mozilla/5.0", "X-aws-ec2-metadata-token-ttl-seconds": "21600"}, ""),
    ("sess-human-01", "203.0.113.50", "GET", "/products?page=2",
     {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"}, ""),
]


EXPOSURES = [("CVE-2024-3400", "zone-edge-gw", 10.0), ("CVE-2023-4966", "app-core-erp", 9.4)]


def seed_environment(c: httpx.Client, auth: dict[str, str]) -> None:
    """Digital twin, two exposures and the inventory synced from them, so placement has real context."""
    print("twin:", c.post("/twin/init-fixtures", headers=auth).json())
    for cve, ref, cvss in EXPOSURES:
        r = c.post("/zero/ingest", headers=auth, json={"cve_id": cve, "asset_ref": ref, "cvss_score": cvss})
        print("exposure:", cve, ref, r.status_code)
    print("inventory sync:", c.post("/inventory/sync", headers=auth).json())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8010")
    ap.add_argument("--sensor-token", default=os.getenv("SENSOR_SHARED_SECRET", "dev-sensor-shared-secret-change-me"))
    ap.add_argument("--environment", action="store_true", help="also seed the digital twin, exposures and inventory")
    ap.add_argument("--environment-only", action="store_true", help="only seed the digital twin, exposures and inventory")
    args = ap.parse_args()
    if not any(h in args.api for h in ("localhost", "127.0.0.1")):
        sys.exit("Refusing to seed a non-local API.")

    c = httpx.Client(base_url=f"{args.api}/api/v1", timeout=20)
    login = c.post("/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD})
    login.raise_for_status()
    auth = {"Authorization": f"Bearer {login.json()['access_token']}"}
    tenant_id = login.json()["user"]["tenant_id"]
    if args.environment or args.environment_only:
        seed_environment(c, auth)
        if args.environment_only:
            return

    asset = c.post("/mirage/assets", headers=auth, json={
        "name": "Helios Ledger API (agent lure)", "template_id": "tpl-rest-ledger-api",
        "endpoint_path": f"/decoy/helios-{uuid4().hex[:6]}", "risk_context": "Internet-facing API lure for agentic recon",
    })
    asset.raise_for_status()
    asset_id = asset.json()["id"]
    c.post(f"/mirage/assets/{asset_id}/deploy", headers=auth)

    catalog = default_catalog()
    for session, ip, method, uri, headers, body in SCENARIOS:
        raw = RequestContext(method=method, uri=uri, headers=headers, body=body, source_ip=ip)
        hit_ids = [h.signature_id for h in catalog.match(raw, max_hits=50)]
        parts = urlsplit(uri)
        event = {
            "tenant_id": tenant_id, "sensor_id": "runtime-edge-01", "asset_id": asset_id, "session_id": session,
            "source_metadata": {"source_ip": ip, "user_agent": headers.get("User-Agent", "unknown"),
                                "headers": redact_mapping(headers)},
            "event_category": "credential_access" if method == "POST" else "reconnaissance",
            "event_action": f"http_{method.lower()}_{parts.path}",
            "redacted_payload": {"method": method, "path": parts.path,
                                 "query": redact_mapping(dict(parse_qsl(parts.query))),
                                 "submitted_credential_fields": ["password"] if "password" in body else [],
                                 "body_length": len(body)},
            "signature_hits": hit_ids,
            "idempotency_key": f"seed-{uuid4()}",
        }
        r = c.post("/ingest/events", headers={"X-Sensor-Token": args.sensor_token}, json=event)
        r.raise_for_status()
        proc = r.json()["processing"]
        print(f"{session:18} {method:4} {uri[:48]:48} hits={len(hit_ids):2} framework={proc.get('agent_framework')}")


if __name__ == "__main__":
    main()

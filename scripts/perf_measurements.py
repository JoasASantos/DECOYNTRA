"""Load check for measurement and summary paths: seeds N events and times the hot endpoints' work.

Usage: .venv/bin/python scripts/perf_measurements.py [--events 100000] [--db sqlite:///...|postgresql+psycopg://...]
Uses a throwaway database (default: a temp SQLite file). Never point it at a real one: it creates and drops data.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for rel in ("apps/api", "packages/event-schema", "packages/deception-sdk", "packages/integration-sdk",
            "packages/agent-signatures", "packages/policy-engine", "modules"):
    sys.path.insert(0, str(ROOT / rel))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=100_000)
    ap.add_argument("--adaptations", type=int, default=20)
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    url = args.db or f"sqlite:///{tempfile.mkdtemp()}/perf.db"
    os.environ["DATABASE_URL"] = url
    from sqlalchemy import create_engine, insert
    from sqlalchemy.orm import sessionmaker

    from app.core.security import Principal, Role
    from app.db.models import Base, DeceptionAdaptation, DeceptionAsset, DeceptionEventRecord, Tenant
    from app.routers.intel import ai_lure_summary, counter_agent_summary
    from app.services.adaptation_measure import measure

    engine = create_engine(url)
    Base.metadata.create_all(engine)
    S = sessionmaker(bind=engine, expire_on_commit=False)
    rng = random.Random(7)
    now = datetime.now(timezone.utc)
    with S() as db:
        t = Tenant(name="Perf", slug=f"perf-{rng.randint(0, 10**9)}")
        db.add(t)
        db.flush()
        asset = DeceptionAsset(tenant_id=t.id, name="Perf lure", asset_type="api", template_id="tpl-rest-ledger-api",
                               endpoint_path="/decoy/perf")
        db.add(asset)
        db.flush()
        tid, aid = t.id, asset.id
        rows = []
        for i in range(args.events):
            sess = f"s{rng.randint(0, args.events // 20)}"
            engaged = rng.random() < 0.6
            payload = {"method": "GET", "path": f"/p/{i % 97}",
                       "counter_agent": {"engaged": True, "delay_ms": rng.randint(0, 3000), "maze_page": rng.random() < 0.5,
                                         "followed_link": rng.random() < 0.3, "canaries_issued": ["dctk_x"] if rng.random() < 0.2 else [],
                                         "tactics": ["tarpit"]} if engaged else None}
            if rng.random() < 0.05:
                payload["llm"] = {"api": "openai_chat", "intent": rng.choice(["credentials", "recon", "other"]), "model": "m"}
            if rng.random() < 0.05:
                payload["mcp"] = {"method": "tools/call", "tool": rng.choice(["read_secret", "list_files"]), "client": "c 1"}
            hits = [{"tier": "T1"}] if rng.random() < 0.3 else []
            rows.append({"id": f"e{i}", "tenant_id": tid, "event_id": f"ev{i}", "idempotency_key": f"k{i}", "sensor_id": "s",
                         "asset_id": aid, "session_id": sess, "event_category": "reconnaissance", "event_action": "x",
                         "redacted_payload_json": json.dumps(payload), "signature_hits_json": json.dumps(hits),
                         "occurred_at": now - timedelta(seconds=rng.randint(0, 48 * 3600))})
        for k in range(0, len(rows), 5000):
            db.execute(insert(DeceptionEventRecord), rows[k:k + 5000])
        for j in range(args.adaptations):
            db.add(DeceptionAdaptation(tenant_id=tid, asset_id=aid, title=f"a{j}", applied_by="u", window_hours=12,
                                       applied_at=now - timedelta(hours=rng.randint(13, 30))))
        db.commit()

    try:
        from app.services.event_processor import backfill_derived  # present once derived columns exist
        with S() as db:
            t0 = time.perf_counter()
            backfill_derived(db, tid)
            db.commit()
            print(f"backfill derived columns: {time.perf_counter() - t0:.2f}s")
    except ImportError:
        pass

    p = Principal("u", tid, Role.ADMINISTRATOR, "perf@x")
    with S() as db:
        ads = db.query(DeceptionAdaptation).filter_by(tenant_id=tid).all()
        t0 = time.perf_counter()
        results = [measure(db, a) for a in ads]
        t_list = time.perf_counter() - t0
        t0 = time.perf_counter()
        measure(db, ads[0])
        t_one = time.perf_counter() - t0
        t0 = time.perf_counter()
        ca = counter_agent_summary(p, db)
        t_ca = time.perf_counter() - t0
        t0 = time.perf_counter()
        ai = ai_lure_summary(p, db)
        t_ai = time.perf_counter() - t0
    print(f"events={args.events} adaptations={len(ads)} db={url.split(':')[0]}")
    print(f"measure one: {t_one * 1000:.0f} ms | list of {len(ads)} (GET /adaptations work): {t_list * 1000:.0f} ms")
    print(f"counter-agent summary: {t_ca * 1000:.0f} ms | ai-lures summary: {t_ai * 1000:.0f} ms")
    print("check:", results[0]["before"]["agent_sessions"], results[0]["after"]["time_burned_per_agent_session_s"],
          ca["engaged_sessions"], round(ca["time_burned_seconds"]), ai["mcp_calls"], ai["prompts"])


if __name__ == "__main__":
    main()

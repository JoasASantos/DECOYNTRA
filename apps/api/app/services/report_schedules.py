"""Scheduled reports: generate on a cadence, keep the PDF, announce it through chosen connectors."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import IntegrationConnector, ReportRun, ReportSchedule, Tenant
from app.db.session import set_tenant_rls_context
from app.services.reports import build_executive, render_pdf

logger = logging.getLogger("decoyntra.reports")
CADENCE = {"weekly": timedelta(days=7), "monthly": timedelta(days=30)}


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def generate(db: Session, tenant_id: str, period_days: int, actor_id: str, schedule_id: str | None = None) -> ReportRun:
    data = build_executive(db, tenant_id, period_days)
    run = ReportRun(tenant_id=tenant_id, schedule_id=schedule_id, period_days=period_days, status="ready",
                    data_json=json.dumps(data, default=str), created_by=actor_id)
    try:
        run.pdf = render_pdf(data)
    except Exception as exc:  # noqa: BLE001 - keep the data even if the PDF cannot be built
        run.error = str(exc)[:1000]
    db.add(run)
    db.flush()
    return run


def _summary_alert(run: ReportRun, data: dict[str, Any], name: str) -> dict[str, Any]:
    h = data["headline"]
    return {
        "id": run.id, "rule_id": "DECOYNTRA-REPORT", "title": f"{name}: {data['report']['period_days']}-day deception report",
        "severity": "high" if h["critical"] else "low", "risk_score": 0, "confidence": 1.0, "session_id": "-", "asset_id": "-",
        "tenant_id": run.tenant_id, "created_at": _utc(run.created_at).isoformat(), "mitre_mappings": [],
        "explanation": (f"{h['detections']} detections ({h['critical']} critical), {h['agent_sessions']} agent sessions, "
                        f"{h['time_burned_s']} s of adversary time burned. Download it under Reports."),
    }


async def deliver(db: Session, run: ReportRun, schedule: ReportSchedule) -> list[dict[str, Any]]:
    from app.services.connector_dispatch import instantiate

    data = json.loads(run.data_json)
    out = []
    for cid in json.loads(schedule.connector_ids_json or "[]"):
        conn = db.scalars(select(IntegrationConnector).where(IntegrationConnector.id == cid,
                                                             IntegrationConnector.tenant_id == schedule.tenant_id)).first()
        if conn is None or not conn.enabled:
            out.append({"connector_id": cid, "ok": False, "detail": "connector missing or paused"})
            continue
        try:
            inst = instantiate(conn)
            if "alerts" not in inst.capabilities:
                out.append({"connector_id": cid, "ok": False, "detail": "connector does not accept messages"})
                continue
            res = await inst.send_alerts([_summary_alert(run, data, schedule.name)])
            out.append({"connector_id": cid, "ok": res.ok, "detail": res.detail})
        except Exception as exc:  # noqa: BLE001 - one failing destination must not stop the others
            out.append({"connector_id": cid, "ok": False, "detail": str(exc)[:300]})
    run.delivered_json = json.dumps(out)
    return out


async def run_schedule(db: Session, schedule: ReportSchedule, now: datetime | None = None) -> ReportRun:
    now = now or datetime.now(timezone.utc)
    run = generate(db, schedule.tenant_id, schedule.period_days, "scheduler", schedule.id)
    await deliver(db, run, schedule)
    schedule.last_run_at = now
    nxt = _utc(schedule.next_run_at)
    while nxt <= now:
        nxt += CADENCE[schedule.cadence]
    schedule.next_run_at = nxt
    return run


async def run_due(bind) -> int:
    factory = sessionmaker(bind=bind, expire_on_commit=False)
    with factory() as db:
        tenant_ids = list(db.scalars(select(Tenant.id)).all())
    ran = 0
    for tid in tenant_ids:
        with factory() as db:
            set_tenant_rls_context(db, tid)
            now = datetime.now(timezone.utc)
            for s in db.scalars(select(ReportSchedule).where(ReportSchedule.tenant_id == tid, ReportSchedule.enabled.is_(True),
                                                             ReportSchedule.next_run_at <= now)).all():
                await run_schedule(db, s, now)
                ran += 1
            db.commit()
    return ran


async def run_poller(bind, interval: float) -> None:
    logger.info("report scheduler started (every %.0fs)", interval)
    while True:
        try:
            await run_due(bind)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("report scheduler pass failed; retrying next interval")
        await asyncio.sleep(interval)

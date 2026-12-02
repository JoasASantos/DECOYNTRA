"""Durable fan-out of SENTINEL alerts to tenant connectors (transactional outbox).

Flow
----
1. ``dispatch_alert`` writes one ``ConnectorDelivery`` row per eligible connector (same request as the alert), so an
   alert is never lost to a crash, a restart or a SIEM outage.
2. Deliveries are attempted right away (background task, or inline in tests) and again by ``run_outbox_poller``.
3. Each attempt *claims* rows with a conditional UPDATE that pushes ``next_attempt_at`` out by a lease, so several API
   replicas or workers never send the same row concurrently; a crash mid-send just lets the lease expire.
4. Failures back off exponentially with jitter; after ``connector_max_attempts`` a row becomes ``dead`` and can be
   re-queued from the UI. Pending rows for one connector are batched into a single ``send_alerts`` call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from integration_connectors import CONNECTOR_SPECS, BaseLiveConnector, ConnectorError, ConnectorResult, build_connector
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.secret_box import SecretBoxError, unseal
from app.db.models import ConnectorDelivery, IntegrationConnector, Tenant
from app.db.session import set_tenant_rls_context

logger = logging.getLogger("decoyntra.connectors")

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
CLAIM_LEASE = timedelta(seconds=120)
BATCH_SIZE = 50
# Tests inject an httpx.MockTransport here; production leaves it None (real network + DNS SSRF re-check).
TRANSPORT_OVERRIDE: httpx.AsyncBaseTransport | None = None
_background: set[asyncio.Task] = set()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def instantiate(row: IntegrationConnector) -> BaseLiveConnector:
    if row.connector_type not in CONNECTOR_SPECS:
        raise ConnectorError(f"Connector type '{row.connector_type}' is not an outbound connector.")
    try:
        secrets = unseal(row.secret_ciphertext)
    except SecretBoxError as exc:
        raise ConnectorError(str(exc)) from exc
    return build_connector(
        row.connector_type,
        json.loads(row.config_json or "{}"),
        secrets,
        allow_private=settings.allow_private_integration_targets,
        verify_tls=settings.integration_verify_tls,
        transport=TRANSPORT_OVERRIDE,
    )


def record_result(db: Session, row: IntegrationConnector, result: ConnectorResult | None, error: str | None = None) -> None:
    row.last_dispatch_at = utcnow()
    if error is not None:
        row.last_status, row.last_error = "error", error[:1000]
    elif result is not None:
        row.last_status = "ok" if result.ok else "error"
        row.last_error = "" if result.ok else result.detail[:1000]


async def run_safely(coro_factory) -> tuple[ConnectorResult | None, str | None]:
    try:
        return await coro_factory(), None
    except ConnectorError as exc:
        return None, str(exc)
    except httpx.HTTPError as exc:
        return None, f"{type(exc).__name__}: {exc}"[:500]
    except Exception as exc:  # never let a remote SIEM break ingestion
        logger.exception("connector dispatch failed")
        return None, f"unexpected error: {type(exc).__name__}"


def backoff_delay(attempts: int) -> timedelta:
    """30s, 60s, 120s, … capped at 1h, with ±20% jitter so retries from many tenants don't synchronise."""
    base = settings.connector_retry_base_seconds * (2 ** max(0, attempts - 1))
    return timedelta(seconds=min(3600.0, base) * random.uniform(0.8, 1.2))


def _eligible(db: Session, tenant_id: str, severity: str) -> list[IntegrationConnector]:
    rows = db.scalars(
        select(IntegrationConnector).where(
            IntegrationConnector.tenant_id == tenant_id,
            IntegrationConnector.enabled.is_(True),
            IntegrationConnector.forward_alerts.is_(True),
        )
    ).all()
    rank = SEVERITY_RANK.get(severity, 0)
    out = []
    for r in rows:
        spec = CONNECTOR_SPECS.get(r.connector_type)
        if spec and "alerts" in spec["cls"].capabilities and rank >= SEVERITY_RANK.get(r.min_severity, 2):
            out.append(r)
    return out


def _claim(db: Session, tenant_id: str, connector_id: str, now: datetime) -> list[ConnectorDelivery]:
    """Claim due pending rows for one connector (lease + attempt counter bumped atomically per row)."""
    candidates = db.scalars(
        select(ConnectorDelivery.id).where(
            ConnectorDelivery.tenant_id == tenant_id,
            ConnectorDelivery.connector_id == connector_id,
            ConnectorDelivery.status == "pending",
            ConnectorDelivery.next_attempt_at <= now,
        ).order_by(ConnectorDelivery.created_at).limit(BATCH_SIZE)
    ).all()
    claimed_ids = []
    for did in candidates:
        res = db.execute(
            update(ConnectorDelivery)
            .where(ConnectorDelivery.id == did, ConnectorDelivery.status == "pending", ConnectorDelivery.next_attempt_at <= now)
            .values(attempts=ConnectorDelivery.attempts + 1, next_attempt_at=now + CLAIM_LEASE)
        )
        if res.rowcount == 1:
            claimed_ids.append(did)
    db.commit()
    if not claimed_ids:
        return []
    return list(db.scalars(select(ConnectorDelivery).where(ConnectorDelivery.id.in_(claimed_ids))).all())


async def process_connector(db: Session, tenant_id: str, connector: IntegrationConnector) -> dict[str, int]:
    """Deliver every due outbox row for one connector in a single batched call."""
    if not connector.enabled:  # paused: rows stay pending and resume when the connector is re-enabled
        return {"delivered": 0, "retrying": 0, "dead": 0}
    now = utcnow()
    rows = _claim(db, tenant_id, connector.id, now)
    if not rows:
        return {"delivered": 0, "retrying": 0, "dead": 0}

    payloads = [json.loads(r.payload_json) for r in rows]

    async def send():
        return await instantiate(connector).send_alerts(payloads)

    result, error = await run_safely(send)

    ok = bool(result and result.ok)
    counts = {"delivered": 0, "retrying": 0, "dead": 0}
    for r in rows:
        if ok:
            r.status, r.delivered_at, r.last_error = "delivered", utcnow(), ""
            counts["delivered"] += 1
        else:
            r.last_error = (error or (result.detail if result else "unknown error"))[:1000]
            if r.attempts >= settings.connector_max_attempts:
                r.status = "dead"
                counts["dead"] += 1
            else:
                r.next_attempt_at = utcnow() + backoff_delay(r.attempts)
                counts["retrying"] += 1
    record_result(db, connector, result, error)
    db.commit()
    if not ok:
        logger.warning("connector %s delivery failed (%s); %s", connector.id, error or (result and result.detail), counts)
    return counts


async def process_tenant(bind, tenant_id: str, connector_ids: list[str] | None = None) -> dict[str, int]:
    session_factory = sessionmaker(bind=bind, expire_on_commit=False)
    totals = {"delivered": 0, "retrying": 0, "dead": 0}
    with session_factory() as db:
        set_tenant_rls_context(db, tenant_id)
        stmt = select(IntegrationConnector).where(IntegrationConnector.tenant_id == tenant_id)
        if connector_ids is not None:
            stmt = stmt.where(IntegrationConnector.id.in_(connector_ids))
        else:
            due = select(ConnectorDelivery.connector_id).where(
                ConnectorDelivery.tenant_id == tenant_id,
                ConnectorDelivery.status == "pending",
                ConnectorDelivery.next_attempt_at <= utcnow(),
            )
            stmt = stmt.where(IntegrationConnector.id.in_(due))
        for connector in db.scalars(stmt).all():
            for k, v in (await process_connector(db, tenant_id, connector)).items():
                totals[k] += v
    return totals


async def process_due(bind) -> dict[str, int]:
    """One poller pass across tenants. Tenants are listed from the non-RLS tenants table, then processed in RLS scope."""
    session_factory = sessionmaker(bind=bind)
    with session_factory() as db:
        tenant_ids = list(db.scalars(select(Tenant.id)).all())
    totals = {"delivered": 0, "retrying": 0, "dead": 0}
    for tid in tenant_ids:
        for k, v in (await process_tenant(bind, tid)).items():
            totals[k] += v
    return totals


async def run_outbox_poller(bind, interval: float) -> None:
    logger.info("connector outbox poller started (every %.0fs)", interval)
    while True:
        try:
            await process_due(bind)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("connector outbox pass failed; retrying next interval")
        await asyncio.sleep(interval)


async def dispatch_alert(db: Session, tenant_id: str, alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Enqueue an alert for every eligible connector, then try to deliver immediately."""
    targets = _eligible(db, tenant_id, str(alert.get("severity", "low")))
    if not targets:
        return []
    payload = json.dumps(alert, default=str)
    for t in targets:
        db.add(ConnectorDelivery(tenant_id=tenant_id, connector_id=t.id, payload_json=payload))
    db.commit()
    ids = [t.id for t in targets]
    bind = db.get_bind()
    if settings.connector_dispatch_mode == "inline":
        await process_tenant(bind, tenant_id, ids)
    else:
        task = asyncio.create_task(process_tenant(bind, tenant_id, ids))
        _background.add(task)
        task.add_done_callback(_background.discard)
    return [{"connector_id": i, "queued": True} for i in ids]


def delivery_counts(db: Session, tenant_id: str) -> dict[str, dict[str, int]]:
    rows = db.execute(
        select(ConnectorDelivery.connector_id, ConnectorDelivery.status, func.count())
        .where(ConnectorDelivery.tenant_id == tenant_id)
        .group_by(ConnectorDelivery.connector_id, ConnectorDelivery.status)
    ).all()
    out: dict[str, dict[str, int]] = {}
    for cid, status, n in rows:
        out.setdefault(cid, {"pending": 0, "delivered": 0, "dead": 0})[status] = n
    return out

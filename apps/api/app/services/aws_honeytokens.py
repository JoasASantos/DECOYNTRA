"""Provider-native AWS honeytokens: real IAM keys that can do nothing, detected wherever they are used.

A token planted in a config file is most often tried against AWS itself, never against a lure. These keys belong
to IAM users with no permissions in a dedicated account; any call made with them (even sts:GetCallerIdentity) is
recorded by CloudTrail, which a poller reads with LookupEvents. The key is also fingerprinted, so presenting it
to a lure is detected as well.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from honeytokens import fingerprint
from integration_connectors import ConnectorError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import CanaryToken, DeceptionAsset, HoneytokenFingerprint, IntegrationConnector, SentinelAlert, Tenant
from app.db.session import set_tenant_rls_context
from app.services.connector_dispatch import dispatch_alert, instantiate

logger = logging.getLogger("decoyntra.aws_honeytokens")
OVERLAP = timedelta(minutes=15)  # CloudTrail delivery lag; re-read a margin and dedupe by event id
MAX_SEEN = 300


def _snippet(kid: str, secret: str) -> str:
    return f"[default]\naws_access_key_id = {kid}\naws_secret_access_key = {secret}\nregion = us-east-1"


async def create(db: Session, tenant_id: str, connector: IntegrationConnector, *, count: int, label: str, planted_in: str,
                 created_by: str, lure: DeceptionAsset, expires_at: datetime | None, inventory_asset_id: str | None) -> list[CanaryToken]:
    inst = instantiate(connector)
    rows: list[CanaryToken] = []
    for i in range(count):
        name = f"{label} #{i + 1}" if count > 1 else label
        creds = await inst.create_key(name)
        fields = {"provider": "aws", "connector_id": connector.id, "user_name": creds["user_name"],
                  "access_key_id": creds["access_key_id"], "secret_access_key": creds["secret_access_key"],
                  "snippet": _snippet(creds["access_key_id"], creds["secret_access_key"]),
                  "last_checked_epoch": int(datetime.now(timezone.utc).timestamp()), "seen_event_ids": []}
        row = CanaryToken(tenant_id=tenant_id, token="htk_" + fingerprint(creds["secret_access_key"])[:40],
                          origin_kind="honeytoken", kind="aws_key", label=name[:255], asset_id=lure.id,
                          fields_json=json.dumps(fields), planted_in=planted_in[:255], inventory_asset_id=inventory_asset_id,
                          expires_at=expires_at, created_by=created_by)
        db.add(row)
        db.flush()
        for secret in (creds["access_key_id"], creds["secret_access_key"]):
            db.add(HoneytokenFingerprint(tenant_id=tenant_id, token_id=row.id, sha256=fingerprint(secret)))
        rows.append(row)
    return rows


async def delete_at_provider(db: Session, row: CanaryToken) -> str:
    fields = json.loads(row.fields_json or "{}")
    if fields.get("provider") != "aws":
        return "not_applicable"
    conn = db.get(IntegrationConnector, fields.get("connector_id"))
    if conn is None:
        return "connector_missing"
    try:
        ok = await instantiate(conn).delete_key(fields["user_name"], fields["access_key_id"])
    except ConnectorError as exc:
        logger.warning("could not delete IAM user %s: %s", fields.get("user_name"), exc)
        return "failed"
    return "deleted" if ok else "failed"


def _alert_for(db: Session, row: CanaryToken, event: dict[str, Any]) -> SentinelAlert:
    from app.services.event_processor import sentinel_engine  # shared engine instance

    reuse = {"token_id": row.id, "token_hint": row.label, "origin_kind": "honeytoken", "label": row.label,
             "kind": row.kind, "planted_in": row.planted_in, "same_session": False, "same_source": False,
             "expired": bool(row.expires_at and (row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc))
                             < datetime.now(timezone.utc))}
    finding = sentinel_engine._apply_canary_reuse(None, [reuse])  # noqa: SLF001 - same rule as at the sensor
    facts = finding.observed_facts + [
        f"Used at AWS: {event.get('event_source')} {event.get('event_name')} in {event.get('region')}"
        + (f" ({event['error_code']})" if event.get("error_code") else "") + f" at {event.get('event_time')}.",
        f"From {event.get('source_ip') or 'unknown address'}" + (f" with {event['user_agent']}" if event.get("user_agent") else "") + ".",
    ]
    return SentinelAlert(
        tenant_id=row.tenant_id, asset_id=row.asset_id, session_id=f"aws-{event.get('event_id') or 'unknown'}"[:128],
        rule_id=finding.rule_id, title=finding.title + " at AWS", severity=finding.severity.value,
        risk_score=finding.risk_score, confidence=finding.confidence, observed_facts_json=json.dumps(facts),
        inferred_objectives_json=json.dumps(finding.inferred_objectives), mitre_mappings_json=json.dumps(finding.mitre_mappings),
        explanation=finding.explanation, agent_framework=None, agent_attribution_json="{}", status="open",
    )


async def poll_tenant(db: Session, tenant_id: str, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    set_tenant_rls_context(db, tenant_id)
    rows = [r for r in db.scalars(select(CanaryToken).where(
        CanaryToken.tenant_id == tenant_id, CanaryToken.origin_kind == "honeytoken", CanaryToken.kind == "aws_key",
        CanaryToken.revoked_at.is_(None))).all() if json.loads(r.fields_json or "{}").get("provider") == "aws"]
    stats = {"checked": 0, "events": 0, "alerts": 0, "errors": 0}
    connectors: dict[str, Any] = {}
    created: list[SentinelAlert] = []
    for row in rows:
        fields = json.loads(row.fields_json)
        cid = fields["connector_id"]
        if cid not in connectors:
            conn = db.get(IntegrationConnector, cid)
            connectors[cid] = instantiate(conn) if conn and conn.enabled else None
        inst = connectors[cid]
        if inst is None:
            continue
        since = int((datetime.fromtimestamp(fields.get("last_checked_epoch", 0), timezone.utc) - OVERLAP).timestamp())
        try:
            events = await inst.lookup_events(fields["access_key_id"], max(0, since))
        except ConnectorError as exc:
            stats["errors"] += 1
            logger.warning("CloudTrail lookup failed for %s: %s", row.id, exc)
            continue
        stats["checked"] += 1
        seen = list(fields.get("seen_event_ids", []))
        for ev in sorted(events, key=lambda e: e.get("event_time") or ""):
            if not ev.get("event_id") or ev["event_id"] in seen:
                continue
            seen.append(ev["event_id"])
            stats["events"] += 1
            row.reuse_count += 1
            row.first_reuse_at = row.first_reuse_at or now
            row.last_reuse_at = now
            row.last_reuse_ip = (ev.get("source_ip") or "")[:64] or None
            row.last_reuse_session = f"aws:{ev.get('event_name')}"[:128]
            alert = _alert_for(db, row, ev)
            db.add(alert)
            created.append(alert)
        fields["seen_event_ids"] = seen[-MAX_SEEN:]
        fields["last_checked_epoch"] = int(now.timestamp())
        row.fields_json = json.dumps(fields)
    db.commit()
    for alert in created:
        stats["alerts"] += 1
        await dispatch_alert(db, tenant_id, {
            "id": alert.id, "rule_id": alert.rule_id, "title": alert.title, "severity": alert.severity,
            "risk_score": alert.risk_score, "confidence": alert.confidence, "session_id": alert.session_id,
            "asset_id": alert.asset_id, "tenant_id": tenant_id, "explanation": alert.explanation,
            "mitre_mappings": json.loads(alert.mitre_mappings_json), "created_at": alert.created_at.isoformat(),
        })
    return stats


async def poll_all(bind) -> dict[str, int]:
    factory = sessionmaker(bind=bind)
    with factory() as db:
        tenant_ids = list(db.scalars(select(Tenant.id)).all())
    totals = {"checked": 0, "events": 0, "alerts": 0, "errors": 0}
    for tid in tenant_ids:
        with factory() as db:
            for k, v in (await poll_tenant(db, tid)).items():
                totals[k] += v
    return totals


async def run_poller(bind, interval: float) -> None:
    logger.info("AWS honeytoken poller started (every %.0fs)", interval)
    while True:
        try:
            await poll_all(bind)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("AWS honeytoken poll failed; retrying next interval")
        await asyncio.sleep(interval)

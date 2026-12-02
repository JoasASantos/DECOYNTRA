"""Core event processing pipeline: validation, redaction, idempotency, SENTINEL evaluation, and WS broadcast."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from agent_signatures import RequestContext, SignatureHit, attribute, default_catalog
from event_schema import DeceptionEvent
from sentinel import SentinelEngine
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.observability import INGESTED_EVENTS_TOTAL, SENTINEL_ALERTS_TOTAL
from app.db.models import DeceptionAsset, DeceptionCampaign, DeceptionEventRecord, SentinelAlert
from app.db.session import set_tenant_rls_context
from app.services import autopilot
from app.services.audit import record_audit_event
from app.services.event_derive import apply as apply_derived
from app.services.event_derive import backfill as backfill_derived  # noqa: F401  (re-export for scripts)
from app.services.behavior_profiles import refresh_profile
from app.services.canaries import register_issued, resolve_fingerprints, resolve_hits
from app.services.connector_dispatch import dispatch_alert
from app.ws.manager import ws_manager
from mirage import MirageService

sentinel_engine = SentinelEngine()
logger = logging.getLogger(__name__)
mirage_service = MirageService()


def resolve_agent_signatures(event: DeceptionEvent) -> list[SignatureHit]:
    """Merge sensor-reported signature IDs (raw-request matching) with a control-plane re-match on redacted data.

    Sensor claims are never trusted for metadata: IDs are resolved against our own catalog and unknown IDs dropped.
    The re-match is defense in depth for sensors running an older catalog.
    """
    catalog = default_catalog()
    query = event.redacted_payload.get("query") or {}
    qs = urlencode({str(k): str(v) for k, v in query.items()}) if isinstance(query, dict) else ""
    path = str(event.redacted_payload.get("path", "/"))
    headers = event.source_metadata.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    headers = {str(k): str(v) for k, v in headers.items()}
    ua = event.source_metadata.get("user_agent")
    if ua and "user-agent" not in {k.lower() for k in headers}:
        headers["user-agent"] = str(ua)
    ctx = RequestContext(
        method=str(event.redacted_payload.get("method", "GET")),
        uri=path + (f"?{qs}" if qs else ""),
        headers=headers,
        source_ip=str(event.source_metadata.get("source_ip", "")),
    )
    merged: dict[str, SignatureHit] = {h.signature_id: h for h in catalog.hits_for_ids(event.signature_hits)}
    for hit in catalog.match(ctx, max_hits=50):
        merged[hit.signature_id] = hit  # prefer control-plane evidence when both matched
    hits = sorted(merged.values(), key=lambda h: ({"T1": 0, "T2": 1}.get(h.tier, 2), -h.confidence))
    return hits[:50]


async def process_sanitized_event(db: Session, raw_event: DeceptionEvent) -> dict[str, Any]:
    """Persist a redacted deception event idempotently, evaluate SENTINEL rules, and notify WebSocket subscribers."""
    event = raw_event.sanitized_copy()
    set_tenant_rls_context(db, event.tenant_id)

    # Verify asset belongs to the claimed tenant (Control Plane never blindly trusts Data Plane claims)
    asset = db.scalars(
        select(DeceptionAsset).where(DeceptionAsset.id == event.asset_id, DeceptionAsset.tenant_id == event.tenant_id)
    ).first()
    if asset is None:
        raise ValueError(f"Asset '{event.asset_id}' not found for tenant '{event.tenant_id}'.")

    # Idempotency / duplicate event detection
    existing = db.scalars(
        select(DeceptionEventRecord).where(
            DeceptionEventRecord.tenant_id == event.tenant_id,
            DeceptionEventRecord.idempotency_key == event.idempotency_key,
        )
    ).first()
    if existing is not None:
        return {"status": "duplicate", "event_id": existing.event_id, "alert_id": None}

    # Session statistics prior to insertion
    prior, prior_paths, seen_path = db.execute(
        select(func.count(DeceptionEventRecord.id), func.count(func.distinct(DeceptionEventRecord.req_path)),
               func.count(DeceptionEventRecord.id).filter(DeceptionEventRecord.req_path == str(event.redacted_payload.get("path", "/"))[:255]))
        .where(DeceptionEventRecord.tenant_id == event.tenant_id, DeceptionEventRecord.session_id == event.session_id)
    ).one()
    session_count = prior + 1
    distinct_path_count = prior_paths + (0 if seen_path else 1)

    agent_hits = resolve_agent_signatures(event)
    verdict = attribute(agent_hits)
    source_ip = str(event.source_metadata.get("source_ip", "0.0.0.0"))[:64]
    # Order matters: resolve returning canaries before registering this response's new ones.
    canary_reuse = resolve_hits(db, event.tenant_id, event.canary_hits, session_id=event.session_id, source_ip=source_ip)
    seen_tokens = {r["token_id"] for r in canary_reuse}
    canary_reuse += [r for r in resolve_fingerprints(db, event.tenant_id, event.credential_fingerprints,
                                                     session_id=event.session_id, source_ip=source_ip)
                     if r["token_id"] not in seen_tokens]
    counter = event.redacted_payload.get("counter_agent") or {}
    if isinstance(counter, dict):
        register_issued(db, event.tenant_id, list(counter.get("canaries_issued") or [])[:20],
                        asset_id=event.asset_id, session_id=event.session_id, source_ip=source_ip)
    # Stored before evaluation so the behavioural profile includes this request.
    if canary_reuse:
        event.redacted_payload["canary_reused"] = True
    record = DeceptionEventRecord(
        tenant_id=event.tenant_id,
        event_id=event.event_id,
        idempotency_key=event.idempotency_key,
        sensor_id=event.sensor_id,
        asset_id=event.asset_id,
        campaign_id=event.campaign_id or asset.campaign_id,
        session_id=event.session_id,
        source_ip=str(event.source_metadata.get("source_ip", "0.0.0.0"))[:64],
        source_metadata_json=json.dumps(event.source_metadata),
        event_category=event.event_category.value,
        event_action=event.event_action,
        severity=event.severity.value,
        detection_confidence=event.detection_confidence,
        mitre_tactics_json=json.dumps(event.mitre_tactics),
        mitre_techniques_json=json.dumps(event.mitre_techniques),
        policy_decision=event.policy_decision,
        redacted_payload_json=json.dumps(event.redacted_payload),
        signature_hits_json=json.dumps([h.to_dict() for h in agent_hits]),
        schema_version=event.schema_version,
        occurred_at=event.timestamp,
        ingested_at=datetime.now(timezone.utc),
    )
    apply_derived(record)
    db.add(record)
    db.flush()
    behavior = refresh_profile(db, event.tenant_id, event.session_id)
    already_flagged = db.scalar(
        select(func.count(SentinelAlert.id)).where(
            SentinelAlert.tenant_id == event.tenant_id,
            SentinelAlert.session_id == event.session_id,
            SentinelAlert.rule_id == "SENTINEL-BEHAV-001",
        )
    ) or 0

    finding = sentinel_engine.evaluate_event(
        event,
        session_event_count=session_count,
        distinct_paths_in_session=distinct_path_count,
        agent_hits=[h.to_dict() for h in agent_hits],
        agent_verdict=verdict.to_dict(),
        canary_reuse=canary_reuse,
        behavior=behavior,
        behavior_already_flagged=bool(already_flagged),
    )
    if finding is not None:
        record.severity = finding.severity.value
        record.detection_confidence = finding.confidence
        record.mitre_techniques_json = json.dumps(finding.mitre_mappings)

    asset.last_interaction_at = datetime.now(timezone.utc)
    asset.health_status = "healthy"

    alert_payload: dict[str, Any] | None = None
    if finding is not None:
        alert = SentinelAlert(
            tenant_id=event.tenant_id,
            asset_id=event.asset_id,
            session_id=event.session_id,
            rule_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity.value,
            risk_score=finding.risk_score,
            confidence=finding.confidence,
            observed_facts_json=json.dumps(finding.observed_facts),
            inferred_objectives_json=json.dumps(finding.inferred_objectives),
            mitre_mappings_json=json.dumps(finding.mitre_mappings),
            explanation=finding.explanation,
            agent_framework=verdict.attributed_framework if finding.rule_id.startswith(("SENTINEL-AGENT", "SENTINEL-CANARY", "SENTINEL-AI")) else None,
            agent_attribution_json=json.dumps(verdict.to_dict()) if agent_hits else "{}",
            status="open",
        )
        db.add(alert)
        db.flush()
        SENTINEL_ALERTS_TOTAL.labels(
            tenant_id=event.tenant_id,
            severity=finding.severity.value,
            rule_id=finding.rule_id,
        ).inc()
        alert_payload = {
            "id": alert.id,
            "rule_id": alert.rule_id,
            "title": alert.title,
            "severity": alert.severity,
            "risk_score": alert.risk_score,
            "confidence": alert.confidence,
            "session_id": alert.session_id,
            "asset_id": alert.asset_id,
            "mitre_mappings": finding.mitre_mappings,
            "agent_framework": alert.agent_framework,
            "canary_reuse": canary_reuse or None,
            "behavior": {"label": behavior["label"], "label_text": behavior["label_text"], "confidence": behavior["confidence"]} if behavior else None,
            "agent_attribution": verdict.to_dict() if agent_hits else None,
            "created_at": alert.created_at.isoformat(),
        }

    # Update campaign effectiveness if linked
    if record.campaign_id:
        campaign = db.scalars(
            select(DeceptionCampaign).where(
                DeceptionCampaign.id == record.campaign_id,
                DeceptionCampaign.tenant_id == event.tenant_id,
            )
        ).first()
        if campaign:
            ev_count = db.scalar(
                select(func.count(DeceptionEventRecord.id)).where(
                    DeceptionEventRecord.tenant_id == event.tenant_id,
                    DeceptionEventRecord.campaign_id == campaign.id,
                )
            ) or 0
            sess_count = db.scalar(
                select(func.count(func.distinct(DeceptionEventRecord.session_id))).where(
                    DeceptionEventRecord.tenant_id == event.tenant_id,
                    DeceptionEventRecord.campaign_id == campaign.id,
                )
            ) or 0
            high_alerts = db.scalar(
                select(func.count(SentinelAlert.id)).where(
                    SentinelAlert.tenant_id == event.tenant_id,
                    SentinelAlert.severity.in_(["high", "critical"]),
                )
            ) or 0
            campaign.effectiveness_score = mirage_service.calculate_campaign_effectiveness(
                ev_count + 1, max(1, sess_count), high_alerts
            )

    record_audit_event(
        db,
        tenant_id=event.tenant_id,
        actor_id=event.sensor_id,
        actor_role="sensor",
        action="telemetry.event.ingested",
        resource_type="deception_event",
        resource_id=event.event_id,
        details={"asset_id": event.asset_id, "severity": record.severity, "rule_id": finding.rule_id if finding else None},
    )
    db.commit()

    INGESTED_EVENTS_TOTAL.labels(
        tenant_id=event.tenant_id,
        category=record.event_category,
        severity=record.severity,
    ).inc()

    ws_message = {
        "type": "telemetry_event",
        "event": {
            "event_id": record.event_id,
            "asset_id": record.asset_id,
            "asset_name": asset.name,
            "session_id": record.session_id,
            "event_category": record.event_category,
            "event_action": record.event_action,
            "severity": record.severity,
            "detection_confidence": record.detection_confidence,
            "source_ip": record.source_ip,
            "mitre_techniques": json.loads(record.mitre_techniques_json),
            "redacted_payload": json.loads(record.redacted_payload_json),
            "agent_signature_hits": [h.signature_id for h in agent_hits],
            "occurred_at": record.occurred_at.isoformat(),
        },
        "alert": alert_payload,
    }
    await ws_manager.broadcast_to_tenant(event.tenant_id, ws_message)

    connector_dispatch: list[dict[str, Any]] = []
    if alert_payload is not None:
        connector_dispatch = await dispatch_alert(db, event.tenant_id, {
            **alert_payload,
            "tenant_id": event.tenant_id,
            "explanation": finding.explanation if finding else "",
            "source_ip": record.source_ip,
            "user_agent": str(event.source_metadata.get("user_agent", ""))[:512] or None,
        })

    autopilot_decisions = await _run_autopilot(db, event.tenant_id, alert_payload, behavior, asset)

    return {
        "status": "processed",
        "event_id": record.event_id,
        "alert_id": alert_payload["id"] if alert_payload else None,
        "agent_framework": alert_payload.get("agent_framework") if alert_payload else None,
        "connector_dispatch": connector_dispatch,
        "autopilot": autopilot_decisions,
    }


async def _run_autopilot(db: Session, tenant_id: str, alert: dict[str, Any] | None, behavior: dict[str, Any] | None,
                         asset: DeceptionAsset) -> list[dict[str, Any]]:
    """Let the autopilot react to the detection and settle finished measurements. Never breaks ingestion."""
    try:
        decisions = await autopilot.on_alert(db, tenant_id, alert, behavior, asset) if alert else []
        decisions += await autopilot.on_alert_contain(db, tenant_id, alert, asset) if alert else []
        decisions += await autopilot.contain_after_engagement(db, tenant_id)
        decisions += await autopilot.enforce_guardrails(db, tenant_id)
        db.commit()
    except Exception:  # noqa: BLE001 - the event is already stored; autopilot failures are logged, not raised
        logger.exception("autopilot failed for tenant %s", tenant_id)
        db.rollback()
        return []
    if decisions:
        await ws_manager.broadcast_to_tenant(tenant_id, {"type": "autopilot", "decisions": decisions})
    return decisions

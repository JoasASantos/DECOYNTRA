"""Reports: one data model for the executive report (JSON, PDF through Typst) and CSV exports per dataset.

The PDF is laid out by a Typst template (app/reports/executive.typ) fed with the same JSON the API returns, so the
numbers in the PDF and in the JSON are always identical. Typst runs with --ignore-system-fonts: the PDF is the same on
every machine. If the typst binary is missing, only the PDF is unavailable.
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.db.models import (
    AutopilotDecision,
    CanaryToken,
    DeceptionAdaptation,
    DeceptionAsset,
    DeceptionEventRecord,
    Sensor,
    SentinelAlert,
    SessionProfile,
    Tenant,
)

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "reports"
REPORT_VERSION = "exec-1.0"

ATTACK = {  # ATT&CK Enterprise techniques emitted by DECOYNTRA rules and signatures
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1213.003": ("Data from Information Repositories: Code Repositories", "Collection"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token", "Defense Evasion"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "Credential Access"),
    "T1592": ("Gather Victim Host Information", "Reconnaissance"),
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
}
DATASETS = ("detections", "sessions", "adaptations", "autopilot", "honeytokens", "sensors")


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _iso(dt: datetime | None) -> str | None:
    d = _utc(dt)
    return d.isoformat() if d else None


def build_executive(db: Session, tenant_id: str, days: int = 30, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    E, A = DeceptionEventRecord, SentinelAlert
    tenant = db.get(Tenant, tenant_id)
    ev_win = (E.tenant_id == tenant_id, E.occurred_at >= start, E.occurred_at < now)
    al_win = (A.tenant_id == tenant_id, A.created_at >= start, A.created_at < now)

    events, sessions, engaged, burned_ms, maze, canaries, reused = db.execute(select(
        func.count(E.id), func.count(func.distinct(E.session_id)),
        func.count(func.distinct(case((E.ca_engaged, E.session_id), else_=None))), func.coalesce(func.sum(E.ca_delay_ms), 0),
        func.sum(case((E.ca_maze, 1), else_=0)), func.coalesce(func.sum(E.ca_canaries), 0),
        func.sum(case((E.canary_reused, 1), else_=0))).where(*ev_win)).one()
    agent_sessions = db.scalar(select(func.count(func.distinct(E.session_id))).where(*ev_win, E.best_tier.in_(("T1", "T2")))) or 0
    by_sev = dict(db.execute(select(A.severity, func.count(A.id)).where(*al_win).group_by(A.severity)).all())
    frameworks = db.execute(select(A.agent_framework, func.count(A.id)).where(*al_win, A.agent_framework.is_not(None))
                            .group_by(A.agent_framework).order_by(func.count(A.id).desc()).limit(8)).all()
    alerts = db.scalars(select(A).where(*al_win).order_by(A.risk_score.desc(), A.created_at.desc()).limit(500)).all()
    names = dict(db.execute(select(DeceptionAsset.id, DeceptionAsset.name).where(DeceptionAsset.tenant_id == tenant_id)).all())
    top = [{"time": _iso(a.created_at), "rule": a.rule_id, "title": a.title, "severity": a.severity, "risk": a.risk_score,
            "lure": names.get(a.asset_id, "?"), "framework": a.agent_framework} for a in alerts[:12]]

    techniques: Counter[str] = Counter()
    for a in alerts:
        techniques.update(set(json.loads(a.mitre_mappings_json or "[]")))
    attack = [{"id": t, "name": ATTACK.get(t, (t, ""))[0], "tactic": ATTACK.get(t, ("", "Other"))[1], "detections": n}
              for t, n in sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))]

    labels = dict(db.execute(select(SessionProfile.label, func.count(SessionProfile.id)).where(
        SessionProfile.tenant_id == tenant_id, SessionProfile.updated_at >= start).group_by(SessionProfile.label)).all())
    ads = db.scalars(select(DeceptionAdaptation).where(DeceptionAdaptation.tenant_id == tenant_id,
                                                       DeceptionAdaptation.applied_at >= start)).all()
    verdicts: Counter[str] = Counter()
    for a in ads:
        m = json.loads(a.measurement_json) if a.measurement_json else None
        verdicts[m["verdict"] if m else ("reverted" if a.reverted_at else "measuring")] += 1
    auto = dict(db.execute(select(AutopilotDecision.decision, func.count(AutopilotDecision.id)).where(
        AutopilotDecision.tenant_id == tenant_id, AutopilotDecision.created_at >= start).group_by(AutopilotDecision.decision)).all())
    ht = db.scalars(select(CanaryToken).where(CanaryToken.tenant_id == tenant_id, CanaryToken.origin_kind == "honeytoken")).all()
    ht_triggered = [t for t in ht if t.last_reuse_at and _utc(t.last_reuse_at) >= start]
    lures = db.execute(select(DeceptionAsset.lifecycle_status, func.count(DeceptionAsset.id)).where(
        DeceptionAsset.tenant_id == tenant_id).group_by(DeceptionAsset.lifecycle_status)).all()
    sensors = db.scalars(select(Sensor).where(Sensor.tenant_id == tenant_id)).all()
    try:
        from app.services.inventory import build_plan

        coverage = build_plan(db, tenant_id, 0, {})["coverage"]
    except Exception:  # noqa: BLE001 - coverage is optional context in a report
        coverage = None

    n_alerts = sum(by_sev.values())
    data: dict[str, Any] = {
        "report": {"version": REPORT_VERSION, "title": "Deception activity report", "tenant": tenant.name if tenant else tenant_id,
                   "period_days": days, "start": start.isoformat(), "end": now.isoformat(), "generated_at": now.isoformat()},
        "headline": {
            "detections": n_alerts, "critical": by_sev.get("critical", 0), "high": by_sev.get("high", 0),
            "sessions": int(sessions or 0), "agent_sessions": int(agent_sessions),
            "time_burned_s": round(int(burned_ms or 0) / 1000, 1), "events": int(events or 0),
        },
        "severity": {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "frameworks": [{"name": f, "detections": n} for f, n in frameworks],
        "behaviour": {k: int(v) for k, v in labels.items()},
        "cost": {"engaged_sessions": int(engaged or 0), "time_burned_s": round(int(burned_ms or 0) / 1000, 1),
                 "maze_pages": int(maze or 0), "canaries_issued": int(canaries or 0), "canary_reuses": int(reused or 0)},
        "adaptations": {"applied": len(ads), "by_verdict": dict(verdicts), "autopilot": {k: int(v) for k, v in auto.items()}},
        "honeytokens": {"total": len(ht), "active": sum(1 for t in ht if not t.revoked_at), "triggered_in_period": len(ht_triggered),
                        "triggered": [{"label": t.label, "kind": t.kind, "planted_in": t.planted_in, "last_used": _iso(t.last_reuse_at),
                                       "from": t.last_reuse_ip} for t in ht_triggered[:10]]},
        "fabric": {"lures": {k: int(v) for k, v in lures}, "coverage": coverage,
                   "sensors": {"enrolled": len(sensors), "active": sum(1 for s in sensors if s.status == "active"),
                               "rejected_events": sum(s.rejected for s in sensors)}},
        "top_detections": top,
        "attack": attack,
    }
    data["frameworks_mapping"] = _mappings(data)
    return data


def _mappings(d: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Which control outcomes the deception fabric supported in the period, with the evidence. Supporting evidence,
    not a compliance attestation."""
    h, c, ht = d["headline"], d["cost"], d["honeytokens"]
    lures_live = d["fabric"]["lures"].get("deployed", 0)
    csf = [
        ("DE.CM", "Continuous monitoring", lures_live > 0, f"{lures_live} live lures observed {h['events']} interactions"),
        ("DE.AE", "Adverse event analysis", h["detections"] > 0, f"{h['detections']} detections with explanations, {len(d['attack'])} ATT&CK techniques"),
        ("ID.RA", "Risk assessment (threat identification)", bool(d["frameworks"]) or h["agent_sessions"] > 0,
         f"{h['agent_sessions']} sessions with agent fingerprints; frameworks: {', '.join(f['name'] for f in d['frameworks']) or 'none attributed'}"),
        ("RS.AN", "Incident analysis", bool(d["top_detections"]), "Session timelines and behaviour profiles for every detection"),
        ("RS.MI", "Incident mitigation", c["engaged_sessions"] > 0 or d["adaptations"]["applied"] > 0,
         f"{c['engaged_sessions']} sessions engaged, {d['adaptations']['applied']} adaptations applied"),
    ]
    iso = [
        ("A.5.7", "Threat intelligence", h["agent_sessions"] > 0 or bool(d["attack"]), "Adversary techniques and tooling observed on the fabric"),
        ("A.8.16", "Monitoring activities", lures_live > 0, f"{lures_live} live lures, any touch is hostile by design"),
        ("A.5.25", "Assessment and decision on information security events", h["detections"] > 0,
         f"{h['detections']} events assessed with risk, confidence and attribution"),
        ("A.5.26", "Response to information security incidents", c["engaged_sessions"] > 0 or ht["triggered_in_period"] > 0,
         f"Counter-agent engagement and {ht['triggered_in_period']} honeytoken triggers acted on"),
        ("A.8.15", "Logging", h["events"] > 0, "Hash-chained audit log and redacted event telemetry"),
    ]
    return {"nist_csf_2": [{"id": i, "name": n, "supported": s, "evidence": e} for i, n, s, e in csf],
            "iso_27001_2022": [{"id": i, "name": n, "supported": s, "evidence": e} for i, n, s, e in iso]}


def typst_binary() -> str | None:
    return os.getenv("TYPST_BIN") or shutil.which("typst")


def render_pdf(data: dict[str, Any], template: str = "executive.typ") -> bytes:
    """Compile the Typst template with ``data`` (written as data.json next to it). Raises RuntimeError on failure."""
    binary = typst_binary()
    if not binary:
        raise RuntimeError("Typst is not installed on this server (set TYPST_BIN or install typst).")
    with tempfile.TemporaryDirectory(prefix="decoyntra-report-") as tmp:
        root = Path(tmp)
        shutil.copy(TEMPLATE_DIR / template, root / "report.typ")
        (root / "data.json").write_text(json.dumps(data, default=str))
        proc = subprocess.run([binary, "compile", "--ignore-system-fonts", "--root", str(root), str(root / "report.typ"),
                               str(root / "report.pdf")], capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError(f"Typst failed: {proc.stderr.strip()[:500]}")
        return (root / "report.pdf").read_bytes()


def csv_dataset(db: Session, tenant_id: str, dataset: str, days: int = 30) -> str:
    if dataset not in DATASETS:
        raise ValueError(f"dataset must be one of {', '.join(DATASETS)}")
    start = datetime.now(timezone.utc) - timedelta(days=days)
    names = dict(db.execute(select(DeceptionAsset.id, DeceptionAsset.name).where(DeceptionAsset.tenant_id == tenant_id)).all())
    buf = io.StringIO()
    w = csv.writer(buf)
    if dataset == "detections":
        w.writerow(["created_at", "rule_id", "title", "severity", "risk_score", "confidence", "lure", "session_id",
                    "agent_framework", "mitre", "status"])
        for a in db.scalars(select(SentinelAlert).where(SentinelAlert.tenant_id == tenant_id, SentinelAlert.created_at >= start)
                            .order_by(SentinelAlert.created_at)):
            w.writerow([_iso(a.created_at), a.rule_id, a.title, a.severity, a.risk_score, a.confidence, names.get(a.asset_id, a.asset_id),
                        a.session_id, a.agent_framework or "", " ".join(json.loads(a.mitre_mappings_json or "[]")), a.status])
    elif dataset == "sessions":
        E = DeceptionEventRecord
        w.writerow(["session_id", "first_seen", "last_seen", "requests", "lures", "signature_tier", "engaged", "time_burned_s",
                    "maze_pages", "canaries", "canary_reused", "behaviour"])
        labels = dict(db.execute(select(SessionProfile.session_id, SessionProfile.label).where(SessionProfile.tenant_id == tenant_id)).all())
        for r in db.execute(select(E.session_id, func.min(E.occurred_at), func.max(E.occurred_at), func.count(E.id),
                                   func.count(func.distinct(E.asset_id)), func.min(E.best_tier),
                                   func.max(case((E.ca_engaged, 1), else_=0)), func.coalesce(func.sum(E.ca_delay_ms), 0),
                                   func.sum(case((E.ca_maze, 1), else_=0)), func.coalesce(func.sum(E.ca_canaries), 0),
                                   func.max(case((E.canary_reused, 1), else_=0)))
                            .where(E.tenant_id == tenant_id, E.occurred_at >= start).group_by(E.session_id).order_by(func.min(E.occurred_at))):
            w.writerow([r[0], _iso(r[1]), _iso(r[2]), r[3], r[4], r[5] or "", bool(r[6]), round(int(r[7]) / 1000, 2), r[8], r[9],
                        bool(r[10]), labels.get(r[0], "")])
    elif dataset == "adaptations":
        w.writerow(["applied_at", "lure", "title", "source", "recommendation_id", "applied_by", "reverted_at", "verdict", "reason"])
        for a in db.scalars(select(DeceptionAdaptation).where(DeceptionAdaptation.tenant_id == tenant_id,
                                                              DeceptionAdaptation.applied_at >= start).order_by(DeceptionAdaptation.applied_at)):
            m = json.loads(a.measurement_json) if a.measurement_json else {}
            w.writerow([_iso(a.applied_at), names.get(a.asset_id, a.asset_id), a.title, a.source, a.recommendation_id or "",
                        a.applied_by, _iso(a.reverted_at) or "", m.get("verdict", "measuring"), m.get("reason", "")])
    elif dataset == "autopilot":
        w.writerow(["created_at", "lure", "recommendation_id", "decision", "reason", "adaptation_id"])
        for d in db.scalars(select(AutopilotDecision).where(AutopilotDecision.tenant_id == tenant_id,
                                                            AutopilotDecision.created_at >= start).order_by(AutopilotDecision.created_at)):
            w.writerow([_iso(d.created_at), names.get(d.asset_id, d.asset_id), d.recommendation_id, d.decision, d.reason, d.adaptation_id or ""])
    elif dataset == "honeytokens":
        w.writerow(["label", "kind", "planted_in", "issued_at", "expires_at", "revoked_at", "reuse_count", "last_used", "last_ip"])
        for t in db.scalars(select(CanaryToken).where(CanaryToken.tenant_id == tenant_id, CanaryToken.origin_kind == "honeytoken")
                            .order_by(CanaryToken.issued_at)):
            w.writerow([t.label, t.kind, t.planted_in, _iso(t.issued_at), _iso(t.expires_at) or "", _iso(t.revoked_at) or "",
                        t.reuse_count, _iso(t.last_reuse_at) or "", t.last_reuse_ip or ""])  # never the secret values
    else:
        w.writerow(["sensor_id", "name", "status", "created_at", "last_seen", "last_ip", "events_received", "rejected"])
        for s in db.scalars(select(Sensor).where(Sensor.tenant_id == tenant_id).order_by(Sensor.created_at)):
            w.writerow([s.id, s.name, s.status, _iso(s.created_at), _iso(s.last_seen_at) or "", s.last_ip or "", s.events_received, s.rejected])
    return buf.getvalue()

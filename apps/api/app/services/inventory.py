"""Light asset inventory: what the deception fabric protects, merged from several sources, and placement over it."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from placement import CRITICALITY, ENVIRONMENT, KINDS, plan
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    CanaryToken,
    CodeDeceptionPlacement,
    DeceptionAsset,
    ExposureFindingRecord,
    InventoryAsset,
    SentinelAlert,
    TwinEdgeRecord,
    TwinNodeRecord,
)

MAX_ROWS = 2000
FIELDS = ("name", "kind", "environment", "zone", "criticality", "internet_facing", "owner", "links", "tags", "key")
TWIN_KIND = {"application": "web_app", "api": "api", "identity": "identity"}


def normalise_key(value: str) -> str:
    v = value.strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.rstrip("/")
    return re.sub(r"\s+", "-", v)[:200]


def _list(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[;|]", v) if x.strip()]
    return []


def _bool(v: Any) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in {"1", "true", "yes", "y", "internet"}


def validate(row: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    name = str(row.get("name") or "").strip()
    if not name:
        return None, "name is required"
    kind = str(row.get("kind") or "web_app").strip().lower()
    if kind not in KINDS:
        return None, f"kind must be one of {', '.join(KINDS)}"
    env = str(row.get("environment") or "production").strip().lower()
    if env not in ENVIRONMENT:
        return None, f"environment must be one of {', '.join(ENVIRONMENT)}"
    crit = str(row.get("criticality") or "medium").strip().lower()
    if crit not in CRITICALITY:
        return None, f"criticality must be one of {', '.join(CRITICALITY)}"
    return {
        "key": normalise_key(str(row.get("key") or name)),
        "name": name[:200],
        "kind": kind,
        "environment": env,
        "zone": (str(row.get("zone") or "default").strip().lower() or "default")[:64],
        "criticality": crit,
        "internet_facing": _bool(row.get("internet_facing", False)),
        "owner": str(row.get("owner") or "")[:120],
        "links": [normalise_key(x) for x in _list(row.get("links"))][:50],
        "tags": _list(row.get("tags"))[:20],
    }, None


def upsert(db: Session, tenant_id: str, rec: dict[str, Any], source: str, ref: str, *, overwrite: bool = True) -> tuple[InventoryAsset, bool]:
    """Insert or merge by key. ``overwrite`` False keeps fields an operator set (used by automatic syncs)."""
    now = datetime.now(timezone.utc)
    row = db.scalars(select(InventoryAsset).where(InventoryAsset.tenant_id == tenant_id, InventoryAsset.key == rec["key"])).first()
    created = row is None
    if created:
        row = InventoryAsset(tenant_id=tenant_id, key=rec["key"], name=rec["name"], kind=rec["kind"], first_seen=now)
        db.add(row)
    if created or overwrite:
        row.name, row.kind = rec["name"], rec["kind"]
        row.environment, row.zone, row.criticality = rec["environment"], rec["zone"], rec["criticality"]
        row.internet_facing, row.owner = rec["internet_facing"], rec["owner"]
        row.tags_json = json.dumps(rec["tags"])
    links = sorted(set(json.loads(row.links_json or "[]")) | set(rec["links"])) if not created else rec["links"]
    row.links_json = json.dumps(links)
    sources = [s for s in json.loads(row.sources_json or "[]") if not (s["source"] == source and s["ref"] == ref)]
    sources.append({"source": source, "ref": ref[:200], "seen_at": now.isoformat()})
    row.sources_json = json.dumps(sources[-10:])
    row.last_seen = now
    db.flush()
    return row, created


def parse(fmt: str, content: str) -> list[dict[str, Any]]:
    if fmt == "json":
        data = json.loads(content)
        rows = data.get("assets", data) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError("Expected a list of assets or {\"assets\": [...]}.")
        return [r for r in rows if isinstance(r, dict)]
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames or "name" not in [f.strip().lower() for f in reader.fieldnames]:
        raise ValueError("CSV needs a header row with at least a 'name' column.")
    return [{(k or "").strip().lower(): v for k, v in r.items()} for r in reader]


def import_rows(db: Session, tenant_id: str, rows: list[dict[str, Any]], source: str = "import") -> dict[str, Any]:
    if len(rows) > MAX_ROWS:
        raise ValueError(f"At most {MAX_ROWS} assets per import.")
    created = updated = 0
    errors: list[dict[str, Any]] = []
    for i, raw in enumerate(rows, start=1):
        rec, err = validate(raw)
        if err:
            errors.append({"row": i, "name": str(raw.get("name") or "")[:80], "error": err})
            continue
        _, is_new = upsert(db, tenant_id, rec, source, f"row {i}")
        created += is_new
        updated += not is_new
    return {"created": created, "updated": updated, "errors": errors[:50], "error_count": len(errors)}


def sync_from_platform(db: Session, tenant_id: str) -> dict[str, Any]:
    """Pull assets DECOYNTRA already knows about: digital twin, exposure findings, repositories with code decoys."""
    counts = {"twin": 0, "exposures": 0, "repositories": 0, "created": 0}
    nodes = db.scalars(select(TwinNodeRecord).where(TwinNodeRecord.tenant_id == tenant_id, TwinNodeRecord.is_synthetic.is_(False))).all()
    edges = db.scalars(select(TwinEdgeRecord).where(TwinEdgeRecord.tenant_id == tenant_id)).all()
    out: dict[str, list[str]] = {}
    for e in edges:
        out.setdefault(e.source_key, []).append(normalise_key(e.target_key))
    for n in nodes:
        kind = TWIN_KIND.get(n.node_type) or ("database" if re.search(r"db|pg|sql|store|ledger|data", n.node_key) else "cloud_account")
        rec, _ = validate({"key": n.node_key, "name": n.label, "kind": kind, "zone": n.zone, "criticality": n.criticality,
                           "internet_facing": n.zone == "dmz", "links": out.get(n.node_key, [])})
        if rec:
            _, new = upsert(db, tenant_id, rec, "digital_twin", n.node_key, overwrite=False)
            counts["twin"] += 1
            counts["created"] += new
    refs = db.scalars(select(ExposureFindingRecord.asset_ref).where(ExposureFindingRecord.tenant_id == tenant_id).distinct()).all()
    for ref in refs:
        guess = "api" if "api" in ref.lower() else "web_app"
        rec, _ = validate({"name": ref, "kind": guess})
        if rec:
            _, new = upsert(db, tenant_id, rec, "exposure_scan", ref, overwrite=False)
            counts["exposures"] += 1
            counts["created"] += new
    repos = db.scalars(select(CodeDeceptionPlacement.repository).where(CodeDeceptionPlacement.tenant_id == tenant_id).distinct()).all()
    for repo in repos:
        rec, _ = validate({"name": repo, "kind": "repository", "zone": "source-code", "criticality": "high"})
        if rec:
            _, new = upsert(db, tenant_id, rec, "github", repo, overwrite=False)
            counts["repositories"] += 1
            counts["created"] += new
    return counts


def serialize(a: InventoryAsset) -> dict[str, Any]:
    return {
        "id": a.id, "key": a.key, "name": a.name, "kind": a.kind, "environment": a.environment, "zone": a.zone,
        "criticality": a.criticality, "internet_facing": a.internet_facing, "owner": a.owner,
        "links": json.loads(a.links_json or "[]"), "tags": json.loads(a.tags_json or "[]"),
        "sources": json.loads(a.sources_json or "[]"),
        "first_seen": (a.first_seen if a.first_seen.tzinfo else a.first_seen.replace(tzinfo=timezone.utc)).isoformat(),
        "last_seen": (a.last_seen if a.last_seen.tzinfo else a.last_seen.replace(tzinfo=timezone.utc)).isoformat(),
    }


def build_plan(db: Session, tenant_id: str, budget: int, templates: dict[str, str]) -> dict[str, Any]:
    inv = [serialize(a) for a in db.scalars(select(InventoryAsset).where(InventoryAsset.tenant_id == tenant_id)).all()]
    lures = [{"id": l.id, "name": l.name, "template_id": l.template_id, "zone": l.deployment_location,
              "lifecycle_status": l.lifecycle_status, "tags": json.loads(l.tags_json or "[]")}
             for l in db.scalars(select(DeceptionAsset).where(DeceptionAsset.tenant_id == tenant_id)).all()]
    exposures: dict[str, dict[str, int]] = {}
    for ex in db.scalars(select(ExposureFindingRecord).where(ExposureFindingRecord.tenant_id == tenant_id,
                                                             ExposureFindingRecord.containment_status != "contained")).all():
        e = exposures.setdefault(normalise_key(ex.asset_ref), {"open": 0, "kev": 0})
        e["open"] += 1
        e["kev"] += int(ex.in_cisa_kev)
    repos = set(db.scalars(select(CodeDeceptionPlacement.repository).where(
        CodeDeceptionPlacement.tenant_id == tenant_id, CodeDeceptionPlacement.status.in_(["pr_open", "merged"]))).all())
    now = datetime.now(timezone.utc)
    planted = {t.inventory_asset_id for t in db.scalars(select(CanaryToken).where(
        CanaryToken.tenant_id == tenant_id, CanaryToken.origin_kind == "honeytoken", CanaryToken.revoked_at.is_(None),
        CanaryToken.inventory_asset_id.is_not(None))).all()
        if not t.expires_at or (t.expires_at if t.expires_at.tzinfo else t.expires_at.replace(tzinfo=timezone.utc)) > now}
    since = now - timedelta(days=7)
    agent_sessions = db.scalar(select(func.count(func.distinct(SentinelAlert.session_id))).where(
        SentinelAlert.tenant_id == tenant_id, SentinelAlert.created_at >= since,
        SentinelAlert.rule_id.like("SENTINEL-AGENT%") | SentinelAlert.rule_id.like("SENTINEL-BEHAV%"))) or 0
    result = plan(inv, lures, exposures=exposures, code_decoy_repos=repos, honeytoken_asset_ids=planted, agent_sessions_7d=agent_sessions,
                  budget=budget, templates=templates)
    by_id = {a["id"]: a for a in inv}
    for a in result["assets"]:
        a.update({k: by_id[a["id"]][k] for k in ("name", "kind", "zone", "environment", "criticality", "internet_facing", "sources")})
    result["agent_sessions_7d"] = agent_sessions
    return result

"""Deception Template Registry: built-in templates plus each tenant's custom, versioned templates.

Lifecycle of a custom template version: draft -> tested (bound to the manifest's sha256) -> published. Editing a
published template opens a new draft version; lures keep the version they were created from until upgraded, so a
publish never changes a running lure silently. Restoring an old version creates a new draft from it (rollback).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from deception_sdk import BUILTIN_TEMPLATES
from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session
from template_manifest import (
    ASSET_TYPES, CATEGORY_TYPE, CUSTOM_CATEGORIES, DYNAMIC_TEMPLATES, ManifestError, blank_manifest, digest, from_builtin,
    render_routes, resolve_params, dry_run, validate,
)

from app.db.models import (
    DeceptionAsset, DeceptionEventRecord, DeceptionTemplateRecord, DeceptionTemplateVersion, SentinelAlert,
)


class RegistryError(ValueError):
    def __init__(self, message: str, status: int = 400, errors: list[str] | None = None):
        super().__init__(message)
        self.status = status
        self.errors = errors or [message]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


# ---------------------------------------------------------------------------------------------------------- lookups
def _builtin_entry(tid: str) -> dict[str, Any]:
    t = BUILTIN_TEMPLATES[tid]
    return {
        "template_id": t.template_id, "name": t.name, "category": t.category, "asset_type": CATEGORY_TYPE.get(t.category, "web"),
        "version": t.version, "description": t.description, "default_endpoint_prefix": t.default_endpoint_prefix,
        "tags": t.tags, "mitre_lures": t.mitre_lures, "routes": list(t.routes.keys()), "parameters": [],
        "source": "builtin", "dynamic": tid in DYNAMIC_TEMPLATES, "network_policy": t.network_policy,
        "security_profile": {"non_root_uid": t.security_profile.non_root_uid,
                             "read_only_root_filesystem": t.security_profile.read_only_root_filesystem,
                             "drop_all_capabilities": t.security_profile.drop_all_capabilities,
                             "outbound_egress_policy": t.security_profile.outbound_egress_policy},
    }


def _template(db: Session, tenant_id: str, key: str) -> DeceptionTemplateRecord:
    rec = db.scalars(select(DeceptionTemplateRecord).where(
        DeceptionTemplateRecord.tenant_id == tenant_id, DeceptionTemplateRecord.template_key == key)).first()
    if rec is None:
        raise RegistryError("Template not found.", 404)
    return rec


def _versions(db: Session, rec: DeceptionTemplateRecord) -> list[DeceptionTemplateVersion]:
    return list(db.scalars(select(DeceptionTemplateVersion).where(DeceptionTemplateVersion.template_id == rec.id)
                           .order_by(DeceptionTemplateVersion.version.desc())).all())


def _version(db: Session, rec: DeceptionTemplateRecord, version: int) -> DeceptionTemplateVersion:
    v = db.scalars(select(DeceptionTemplateVersion).where(DeceptionTemplateVersion.template_id == rec.id,
                                                          DeceptionTemplateVersion.version == version)).first()
    if v is None:
        raise RegistryError(f"Version {version} not found.", 404)
    return v


def catalog(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    """Templates a lure can be created from: every built-in plus the tenant's published custom templates."""
    out = [_builtin_entry(tid) for tid in BUILTIN_TEMPLATES]
    for rec in db.scalars(select(DeceptionTemplateRecord).where(DeceptionTemplateRecord.tenant_id == tenant_id,
                                                               DeceptionTemplateRecord.status == "published")).all():
        v = _version(db, rec, rec.published_version)
        m = json.loads(v.manifest_json)
        out.append({
            "template_id": rec.template_key, "name": m["name"], "category": m["category"],
            "asset_type": CATEGORY_TYPE.get(m["category"], "web"), "version": f"v{v.version}", "description": m["description"],
            "default_endpoint_prefix": m["endpoint_prefix"], "tags": m["tags"], "mitre_lures": m["mitre"],
            "routes": list(m["routes"].keys()), "parameters": m["parameters"], "source": "custom", "dynamic": False,
            "network_policy": {"egress": "deny-all", "ingress": "sensor-proxy-only"},
            "security_profile": _builtin_entry("tpl-http-corp-portal")["security_profile"],
        })
    return out


def resolve_for_new_lure(db: Session, tenant_id: str, template_id: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """What a new lure needs from its template: category, prefix, tags, and the pinned version for custom templates."""
    if template_id in BUILTIN_TEMPLATES:
        if params:
            raise RegistryError("Built-in templates take no parameters.")
        t = BUILTIN_TEMPLATES[template_id]
        return {"category": t.category, "prefix": t.default_endpoint_prefix, "tags": t.tags, "name": t.name, "pin": None}
    rec = _template(db, tenant_id, template_id)
    if rec.status != "published" or rec.published_version is None:
        raise RegistryError("This template has no published version yet.", 409)
    m = json.loads(_version(db, rec, rec.published_version).manifest_json)
    try:
        values = resolve_params(m, params)
    except ManifestError as exc:
        raise RegistryError("Invalid template parameters.", 422, exc.errors) from exc
    return {"category": m["category"], "prefix": m["endpoint_prefix"], "tags": m["tags"], "name": m["name"],
            "pin": {"key": rec.template_key, "version": rec.published_version, "params": values}}


def routes_for_asset(asset: DeceptionAsset) -> dict[str, dict[str, Any]]:
    """Routes the runtime should serve for this lure: built-in routes, or the pinned custom version rendered."""
    if asset.template_id in BUILTIN_TEMPLATES:
        return BUILTIN_TEMPLATES[asset.template_id].routes
    pin = json.loads(asset.config_json or "{}").get("template") or {}
    db = object_session(asset)
    if db is None or not pin:
        return {}
    rec = db.scalars(select(DeceptionTemplateRecord).where(DeceptionTemplateRecord.tenant_id == asset.tenant_id,
                                                           DeceptionTemplateRecord.template_key == asset.template_id)).first()
    if rec is None:
        return {}
    v = db.scalars(select(DeceptionTemplateVersion).where(DeceptionTemplateVersion.template_id == rec.id,
                                                          DeceptionTemplateVersion.version == pin.get("version"))).first()
    if v is None:
        return {}
    try:
        return render_routes(json.loads(v.manifest_json), pin.get("params"))
    except ManifestError:
        return {}


def upgrade_lure(db: Session, asset: DeceptionAsset) -> dict[str, Any]:
    """Move a lure to its template's latest published version, keeping its parameter values."""
    cfg = json.loads(asset.config_json or "{}")
    pin = cfg.get("template")
    if not pin:
        raise RegistryError("Built-in lures follow the platform release; there is nothing to upgrade.")
    rec = _template(db, asset.tenant_id, asset.template_id)
    if rec.published_version is None or rec.published_version == pin["version"]:
        raise RegistryError("This lure already uses the latest published version.", 409)
    m = json.loads(_version(db, rec, rec.published_version).manifest_json)
    kept = {k: v for k, v in (pin.get("params") or {}).items() if k in {p["key"] for p in m["parameters"]}}
    try:
        values = resolve_params(m, kept)
    except ManifestError as exc:
        raise RegistryError("The lure's parameters do not fit the new version.", 422, exc.errors) from exc
    previous = pin["version"]
    cfg["template"] = {"key": rec.template_key, "version": rec.published_version, "params": values}
    asset.config_json = json.dumps(cfg)
    asset.config_version += 1
    return {"from_version": previous, "to_version": rec.published_version}


# ---------------------------------------------------------------------------------------------------------- studio
def _usage(db: Session, tenant_id: str) -> dict[str, dict[str, Any]]:
    lures: dict[str, dict[str, Any]] = {}
    for tid, status, n in db.execute(select(DeceptionAsset.template_id, DeceptionAsset.lifecycle_status, func.count(DeceptionAsset.id))
                                     .where(DeceptionAsset.tenant_id == tenant_id)
                                     .group_by(DeceptionAsset.template_id, DeceptionAsset.lifecycle_status)).all():
        u = lures.setdefault(tid, {"lures": 0, "live": 0, "interactions": 0, "sessions": 0, "detections": 0})
        u["lures"] += n
        u["live"] += n if status == "deployed" else 0
    for tid, events, sessions in db.execute(
            select(DeceptionAsset.template_id, func.count(DeceptionEventRecord.id), func.count(func.distinct(DeceptionEventRecord.session_id)))
            .join(DeceptionAsset, DeceptionAsset.id == DeceptionEventRecord.asset_id)
            .where(DeceptionEventRecord.tenant_id == tenant_id).group_by(DeceptionAsset.template_id)).all():
        lures.setdefault(tid, {"lures": 0, "live": 0, "interactions": 0, "sessions": 0, "detections": 0})
        lures[tid].update(interactions=events, sessions=sessions)
    for tid, n in db.execute(select(DeceptionAsset.template_id, func.count(SentinelAlert.id))
                             .join(DeceptionAsset, DeceptionAsset.id == SentinelAlert.asset_id)
                             .where(SentinelAlert.tenant_id == tenant_id, SentinelAlert.confidence >= 0.8)
                             .group_by(DeceptionAsset.template_id)).all():
        lures.setdefault(tid, {"lures": 0, "live": 0, "interactions": 0, "sessions": 0, "detections": 0})["detections"] = n
    for u in lures.values():
        # Share of lures from this template that anyone touched, as a rough "does it draw interest" signal.
        u["sessions_per_lure"] = round(u["sessions"] / u["lures"], 1) if u["lures"] else 0.0
    return lures


def _serialize_version(v: DeceptionTemplateVersion, with_manifest: bool = False) -> dict[str, Any]:
    test = json.loads(v.test_json) if v.test_json else None
    out = {"version": v.version, "state": v.state, "sha256": v.sha256, "change_note": v.change_note,
           "created_at": _iso(v.created_at), "published_at": _iso(v.published_at),
           "tested": bool(test and test.get("digest") == v.sha256), "test_ok": bool(test and test.get("ok") and test.get("digest") == v.sha256)}
    if with_manifest:
        out["manifest"] = json.loads(v.manifest_json)
        out["test"] = test if test and test.get("digest") == v.sha256 else None
    return out


def studio_list(db: Session, tenant_id: str) -> dict[str, Any]:
    usage = _usage(db, tenant_id)
    empty = {"lures": 0, "live": 0, "interactions": 0, "sessions": 0, "detections": 0, "sessions_per_lure": 0.0}
    items = [{**_builtin_entry(tid), "status": "published", "usage": usage.get(tid, empty), "has_draft": False}
             for tid in BUILTIN_TEMPLATES]
    for rec in db.scalars(select(DeceptionTemplateRecord).where(DeceptionTemplateRecord.tenant_id == tenant_id)
                          .order_by(DeceptionTemplateRecord.updated_at.desc())).all():
        versions = _versions(db, rec)
        latest = versions[0] if versions else None
        m = json.loads(latest.manifest_json) if latest else {}
        items.append({
            "template_id": rec.template_key, "name": rec.name, "category": rec.category,
            "asset_type": CATEGORY_TYPE.get(rec.category, "web"), "description": m.get("description", ""),
            "version": f"v{rec.published_version}" if rec.published_version else "unpublished",
            "status": rec.status, "source": "custom", "dynamic": False, "based_on": rec.based_on,
            "has_draft": bool(latest and latest.state == "draft"), "tags": m.get("tags", []), "mitre_lures": m.get("mitre", []),
            "routes": list((m.get("routes") or {}).keys()), "usage": usage.get(rec.template_key, empty),
            "updated_at": _iso(rec.updated_at),
        })
    return {"templates": items, "asset_types": [{"id": k, "label": v["label"], "categories": v["categories"]} for k, v in ASSET_TYPES.items()],
            "custom_categories": CUSTOM_CATEGORIES}


def studio_detail(db: Session, tenant_id: str, key: str) -> dict[str, Any]:
    if key in BUILTIN_TEMPLATES:
        return {"template_id": key, "source": "builtin", "status": "published", "dynamic": key in DYNAMIC_TEMPLATES,
                "name": BUILTIN_TEMPLATES[key].name, "manifest": from_builtin(BUILTIN_TEMPLATES[key]), "versions": [],
                "draft": None, "published": None, "diff": None}
    rec = _template(db, tenant_id, key)
    versions = _versions(db, rec)
    draft = next((v for v in versions if v.state == "draft"), None)
    published = next((v for v in versions if v.version == rec.published_version), None)
    return {
        "template_id": rec.template_key, "source": "custom", "status": rec.status, "dynamic": False, "name": rec.name,
        "based_on": rec.based_on, "published_version": rec.published_version,
        "versions": [_serialize_version(v) for v in versions],
        "draft": _serialize_version(draft, True) if draft else None,
        "published": _serialize_version(published, True) if published else None,
        "diff": diff(json.loads(published.manifest_json), json.loads(draft.manifest_json)) if draft and published else None,
    }


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    o, n = old.get("routes", {}), new.get("routes", {})
    fields = [f for f in ("name", "category", "description", "endpoint_prefix", "tags", "mitre", "parameters") if old.get(f) != new.get(f)]
    return {"fields": fields, "added_routes": sorted(set(n) - set(o)), "removed_routes": sorted(set(o) - set(n)),
            "changed_routes": sorted(p for p in set(o) & set(n) if o[p] != n[p])}


def create(db: Session, tenant_id: str, actor_id: str, from_template: str | None, category: str | None, name: str | None) -> DeceptionTemplateRecord:
    if from_template:
        if from_template in DYNAMIC_TEMPLATES:
            raise RegistryError("AI lures answer dynamically in the runtime and cannot be copied into a static template.")
        if from_template in BUILTIN_TEMPLATES:
            manifest = from_builtin(BUILTIN_TEMPLATES[from_template])
        else:
            src = _template(db, tenant_id, from_template)
            manifest = json.loads(_versions(db, src)[0].manifest_json)
        manifest["name"] = (name or f"{manifest['name']} (copy)")[:120]
    else:
        if category and category not in CUSTOM_CATEGORIES:
            raise RegistryError(f"Category must be one of: {', '.join(CUSTOM_CATEGORIES)}.")
        manifest = blank_manifest(category or "synthetic_rest_api")
        manifest["name"] = (name or "Untitled template")[:120]
        manifest["parameters"] = [{"key": "service_name", "label": "Service name", "default": "billing-gateway", "max_length": 80}]
    rec = DeceptionTemplateRecord(tenant_id=tenant_id, template_key=f"ctpl-{uuid4().hex[:12]}", name=manifest["name"],
                                  category=manifest["category"], status="draft", based_on=from_template, created_by=actor_id)
    db.add(rec)
    db.flush()
    db.add(DeceptionTemplateVersion(tenant_id=tenant_id, template_id=rec.id, version=1, state="draft",
                                    manifest_json=json.dumps(manifest), sha256=digest(manifest),
                                    change_note=f"Copied from {from_template}" if from_template else "Created", created_by=actor_id))
    db.flush()
    return rec


def save_draft(db: Session, tenant_id: str, actor_id: str, key: str, manifest: dict[str, Any], change_note: str) -> DeceptionTemplateVersion:
    """Store an edited manifest as the draft. Saving is allowed with errors (work in progress); publishing is not."""
    rec = _template(db, tenant_id, key)
    if rec.status == "archived":
        raise RegistryError("Archived templates are read-only. Restore it first.", 409)
    if not isinstance(manifest, dict) or len(json.dumps(manifest)) > 400_000:
        raise RegistryError("Manifest must be a JSON object under 400 KB.")
    versions = _versions(db, rec)
    draft = next((v for v in versions if v.state == "draft"), None)
    if draft is None:
        draft = DeceptionTemplateVersion(tenant_id=tenant_id, template_id=rec.id, version=(versions[0].version + 1 if versions else 1),
                                         state="draft", manifest_json="{}", sha256="", created_by=actor_id)
        db.add(draft)
    draft.manifest_json = json.dumps(manifest)
    draft.sha256 = digest(manifest)
    draft.change_note = (change_note or "").strip()[:300]
    draft.test_json = None
    rec.name = str(manifest.get("name") or rec.name)[:160]
    if manifest.get("category") in CUSTOM_CATEGORIES:
        rec.category = manifest["category"]
    rec.updated_at = _now()
    db.flush()
    return draft


def _draft(db: Session, rec: DeceptionTemplateRecord) -> DeceptionTemplateVersion:
    draft = next((v for v in _versions(db, rec) if v.state == "draft"), None)
    if draft is None:
        raise RegistryError("There is no draft to test or publish. Edit the template first.", 409)
    return draft


def run_test(db: Session, tenant_id: str, key: str, params: dict[str, Any] | None) -> dict[str, Any]:
    rec = _template(db, tenant_id, key)
    draft = _draft(db, rec)
    result = dry_run(json.loads(draft.manifest_json), params)
    if result["ok"]:
        normalized = validate(json.loads(draft.manifest_json))["normalized"]
        # Store the normalized manifest so what was tested is exactly what gets published.
        draft.manifest_json = json.dumps(normalized)
        draft.sha256 = digest(normalized)
        result["digest"] = draft.sha256
    draft.test_json = json.dumps({**result, "tested_at": _now().isoformat()})
    return result


def publish(db: Session, tenant_id: str, actor_id: str, key: str) -> DeceptionTemplateVersion:
    rec = _template(db, tenant_id, key)
    draft = _draft(db, rec)
    test = json.loads(draft.test_json) if draft.test_json else None
    if not test or test.get("digest") != draft.sha256:
        raise RegistryError("Run the test on this exact draft before publishing.", 409)
    if not test.get("ok"):
        raise RegistryError("The last test failed. Fix the draft and test again.", 409)
    if rec.published_version is not None:
        _version(db, rec, rec.published_version).state = "superseded"
    draft.state, draft.published_at, draft.published_by = "published", _now(), actor_id
    rec.published_version, rec.status, rec.updated_at = draft.version, "published", _now()
    return draft


def restore(db: Session, tenant_id: str, actor_id: str, key: str, version: int) -> DeceptionTemplateVersion:
    rec = _template(db, tenant_id, key)
    old = _version(db, rec, version)
    return save_draft(db, tenant_id, actor_id, key, json.loads(old.manifest_json), f"Restored from v{version}")


def set_archived(db: Session, tenant_id: str, key: str, archived: bool) -> DeceptionTemplateRecord:
    rec = _template(db, tenant_id, key)
    if archived:
        rec.status = "archived"
    else:
        rec.status = "published" if rec.published_version else "draft"
    rec.updated_at = _now()
    return rec


def discard_draft(db: Session, tenant_id: str, key: str) -> None:
    rec = _template(db, tenant_id, key)
    draft = _draft(db, rec)
    if rec.published_version is None:
        raise RegistryError("This is the only version; archive the template instead.", 409)
    db.delete(draft)


def preview(manifest: dict[str, Any], route: str, params: dict[str, Any] | None) -> dict[str, Any]:
    v = validate(manifest)
    if not v["ok"]:
        return {"ok": False, "errors": v["errors"], "warnings": v["warnings"]}
    try:
        rendered = render_routes(v["normalized"], params)
    except ManifestError as exc:
        return {"ok": False, "errors": exc.errors, "warnings": v["warnings"]}
    if route not in rendered:
        return {"ok": False, "errors": [f"No route {route}."], "warnings": v["warnings"]}
    r = rendered[route]
    return {"ok": True, "errors": [], "warnings": v["warnings"], "status": r["status"], "content_type": r["content_type"],
            "event": r["event"], "body": r["body"]}

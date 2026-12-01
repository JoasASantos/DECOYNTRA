"""TAXII 2.1 server (read-only) so SIEMs/TIPs (Microsoft Sentinel TI, OpenCTI, MISP) can pull DECOYNTRA intel.

Collections
* ``agent-signatures``  — the offensive AI-agent fingerprint catalog as STIX 2.1 indicators/tools.
* ``tenant-indicators`` — indicators observed or curated in this tenant (HUNT store).

Auth: HTTP Basic with username = tenant id and password = a TAXII token issued by a ``taxii_server`` connector,
or a regular DECOYNTRA Bearer access token.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from datetime import datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from agent_signatures import default_catalog
from agent_stix import catalog_to_stix, tenant_indicators_to_stix
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.secret_box import token_digest
from app.core.security import decode_access_token
from app.db.models import IntegrationConnector, ThreatIndicatorRecord
from app.db.session import get_db, set_tenant_rls_context

router = APIRouter(prefix="/taxii2", tags=["TAXII 2.1"])

TAXII_MEDIA = "application/taxii+json;version=2.1"
COLLECTIONS = {
    str(uuid5(NAMESPACE_URL, "https://decoyntra.io/taxii/agent-signatures")): {
        "alias": "agent-signatures",
        "title": "DECOYNTRA — Offensive AI Agent Fingerprints",
        "description": "Framework-attributable (T1) and technique (T2/T3) fingerprints of agentic attack frameworks. "
                       "Sources: ThreatDefence/agentic-attack-detections, Raven-Gt/ai-agent-attack-signatures (MIT).",
    },
    str(uuid5(NAMESPACE_URL, "https://decoyntra.io/taxii/tenant-indicators")): {
        "alias": "tenant-indicators",
        "title": "DECOYNTRA — Tenant Deception Indicators",
        "description": "Indicators observed by this tenant's deception fabric or curated in HUNT.",
    },
}
ALIASES = {v["alias"]: k for k, v in COLLECTIONS.items()}


def taxii(content: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status_code, media_type=TAXII_MEDIA)


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.",
                         headers={"WWW-Authenticate": 'Basic realm="DECOYNTRA TAXII"'})


def taxii_tenant(request: Request, db: Session = Depends(get_db)) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, cred = header.partition(" ")
    if scheme.lower() == "bearer" and cred:
        try:
            return str(decode_access_token(cred.strip())["tenant_id"])
        except Exception as exc:
            raise _unauthorized() from exc
    if scheme.lower() != "basic" or not cred:
        raise _unauthorized()
    try:
        username, _, password = base64.b64decode(cred.strip(), validate=True).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise _unauthorized() from exc
    if not username or not password.startswith("dctx_"):
        raise _unauthorized()
    set_tenant_rls_context(db, username)
    row = db.scalars(select(IntegrationConnector).where(
        IntegrationConnector.tenant_id == username,
        IntegrationConnector.connector_type == "taxii_server",
        IntegrationConnector.enabled.is_(True),
        IntegrationConnector.access_token_hash == token_digest(password),
    )).first()
    if row is None or not hmac.compare_digest(row.access_token_hash or "", token_digest(password)):
        raise _unauthorized()
    return username


def _collection_info(cid: str) -> dict[str, Any]:
    meta = COLLECTIONS[cid]
    return {"id": cid, "title": meta["title"], "description": meta["description"], "alias": meta["alias"],
            "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}


def _resolve(collection_id: str) -> str:
    cid = ALIASES.get(collection_id, collection_id)
    if cid not in COLLECTIONS:
        raise HTTPException(status_code=404, detail="Collection not found.")
    return cid


@router.get("/")
def discovery(request: Request, tenant_id: str = Depends(taxii_tenant)):
    base = str(request.base_url).rstrip("/")
    return taxii({"title": "DECOYNTRA TAXII 2.1", "description": "Adaptive Cyber Deception Platform threat intel",
                  "default": f"{base}/taxii2/api/", "api_roots": [f"{base}/taxii2/api/"]})


@router.get("/api/")
def api_root(tenant_id: str = Depends(taxii_tenant)):
    return taxii({"title": "DECOYNTRA", "versions": ["application/taxii+json;version=2.1"],
                  "max_content_length": 10_485_760})


@router.get("/api/collections/")
def collections(tenant_id: str = Depends(taxii_tenant)):
    return taxii({"collections": [_collection_info(cid) for cid in COLLECTIONS]})


@router.get("/api/collections/{collection_id}/")
def collection(collection_id: str, tenant_id: str = Depends(taxii_tenant)):
    return taxii(_collection_info(_resolve(collection_id)))


@router.get("/api/collections/{collection_id}/objects/")
def objects(
    collection_id: str,
    request: Request,
    limit: int = Query(default=500, ge=1, le=2000),
    next: str | None = Query(default=None, max_length=20),
    added_after: str | None = Query(default=None, max_length=40),
    tenant_id: str = Depends(taxii_tenant),
    db: Session = Depends(get_db),
):
    cid = _resolve(collection_id)
    type_filter = {t for t in request.query_params.get("match[type]", "").split(",") if t}

    if COLLECTIONS[cid]["alias"] == "agent-signatures":
        objs = catalog_to_stix(default_catalog())
    else:
        set_tenant_rls_context(db, tenant_id)
        stmt = select(ThreatIndicatorRecord).where(ThreatIndicatorRecord.tenant_id == tenant_id)
        if added_after:
            try:
                stmt = stmt.where(ThreatIndicatorRecord.created_at > datetime.fromisoformat(added_after.replace("Z", "+00:00")))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="added_after must be an RFC 3339 timestamp.") from exc
        rows = db.scalars(stmt.order_by(ThreatIndicatorRecord.created_at).limit(20_000)).all()
        objs = tenant_indicators_to_stix(tenant_id, [
            {"indicator_type": r.indicator_type, "value": r.value, "confidence": r.confidence, "source": r.source,
             "notes": r.notes, "created_at": r.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z")} for r in rows])

    if type_filter:
        objs = [o for o in objs if o["type"] in type_filter]
    try:
        offset = int(next) if next else 0
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid 'next' cursor.") from exc
    page = objs[offset:offset + limit]
    more = offset + limit < len(objs)
    envelope: dict[str, Any] = {"more": more, "objects": page}
    if more:
        envelope["next"] = str(offset + limit)
    return taxii(envelope)

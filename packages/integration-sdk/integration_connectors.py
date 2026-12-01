"""Live SIEM / Threat-Intel connectors: Elastic, Splunk HEC, Microsoft Sentinel, MISP, TAXII 2.1.

Design rules
------------
* Every outbound URL passes the SSRF policy twice: syntactically at configuration time and again at dispatch time
  after DNS resolution (blocks DNS-rebinding to private/link-local ranges unless private targets are allowed).
* No redirects are followed, all calls have short timeouts, TLS verification is on by default.
* Connectors receive *canonical* alert dicts (see ``canonical_alert``) — they never touch the database.
* An ``httpx`` transport can be injected for tests; production uses the default network transport.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import time
from abc import ABC
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from policy_engine import validate_outbound_webhook_url

USER_AGENT = "DECOYNTRA-Connectors/1.0"
TAXII_MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA = "application/stix+json;version=2.1"


class ConnectorError(Exception):
    pass


@dataclass
class ConnectorResult:
    ok: bool
    connector: str
    detail: str
    status_code: int | None = None
    sent: int = 0
    data: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {"ok": self.ok, "connector": self.connector, "detail": self.detail[:500],
                "status_code": self.status_code, "sent": self.sent, "received": len(self.data)}


# ---------------------------------------------------------------------------------------------------------------------
# SSRF guard with DNS resolution
# ---------------------------------------------------------------------------------------------------------------------

def validate_target_url(url: str, allow_private: bool = False) -> None:
    ok, reason = validate_outbound_webhook_url(url, allow_private_lab=allow_private)
    if not ok:
        raise ConnectorError(f"URL rejected by SSRF policy: {reason}")


async def resolve_and_validate(url: str, allow_private: bool = False) -> None:
    """Re-validate at send time: every resolved address of the host must be public (unless private is allowed)."""
    validate_target_url(url, allow_private)
    if allow_private:
        return
    host = urlparse(url).hostname or ""
    try:
        ip_address(host)
        return  # literal IPs were already checked syntactically
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectorError(f"DNS resolution failed for {host}: {exc}") from exc
    for info in infos:
        addr = ip_address(info[4][0])
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            raise ConnectorError(f"Host {host} resolves to non-public address {addr}; blocked by SSRF policy.")


# ---------------------------------------------------------------------------------------------------------------------
# Canonical alert + format helpers
# ---------------------------------------------------------------------------------------------------------------------

def canonical_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Normalise an alert dict coming from the control plane into the shape every connector formats from."""
    created = alert.get("created_at") or datetime.now(timezone.utc).isoformat()
    attribution = alert.get("agent_attribution") or {}
    return {
        "id": str(alert.get("id", "")),
        "tenant_id": str(alert.get("tenant_id", "")),
        "asset_id": str(alert.get("asset_id", "")),
        "session_id": str(alert.get("session_id", "")),
        "rule_id": str(alert.get("rule_id", "DCTR-000")),
        "title": str(alert.get("title", "DECOYNTRA Sentinel Alert")),
        "severity": str(alert.get("severity", "medium")),
        "risk_score": int(alert.get("risk_score", 50)),
        "confidence": float(alert.get("confidence", 0.7)),
        "mitre_mappings": list(alert.get("mitre_mappings", [])),
        "agent_framework": alert.get("agent_framework"),
        "agent_tier": attribution.get("best_tier"),
        "agent_candidates": [c.get("framework") for c in attribution.get("candidate_frameworks", [])][:5],
        "source_ip": alert.get("source_ip"),
        "user_agent": alert.get("user_agent"),
        "explanation": str(alert.get("explanation", ""))[:2000],
        "created_at": created if isinstance(created, str) else created.isoformat(),
    }


def to_ecs(a: dict[str, Any]) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "@timestamp": a["created_at"],
        "ecs": {"version": "8.11"},
        "message": a["title"],
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "type": ["indicator"],
            "severity": a["risk_score"],
            "risk_score": a["risk_score"],
            "module": "decoyntra",
            "dataset": "decoyntra.sentinel",
            "id": a["id"],
        },
        "rule": {"id": a["rule_id"], "name": a["title"], "description": a["explanation"]},
        "threat": {"framework": "MITRE ATT&CK", "technique": {"id": a["mitre_mappings"]}},
        "labels": {"deception": "true"},
        "decoyntra": {
            "tenant_id": a["tenant_id"], "asset_id": a["asset_id"], "session_id": a["session_id"],
            "confidence": a["confidence"], "agent_framework": a["agent_framework"], "agent_tier": a["agent_tier"],
            "agent_candidates": a["agent_candidates"],
        },
    }
    if a.get("source_ip"):
        doc["source"] = {"ip": a["source_ip"]}
    if a.get("user_agent"):
        doc["user_agent"] = {"original": a["user_agent"]}
    return doc


def _epoch(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


# ---------------------------------------------------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------------------------------------------------

class BaseLiveConnector(ABC):
    type_name: str = "base"
    capabilities: frozenset[str] = frozenset()  # subset of {"alerts", "push_indicators", "pull_indicators"}

    def __init__(self, *, allow_private: bool = False, verify_tls: bool = True,
                 transport: httpx.AsyncBaseTransport | None = None, timeout: float = 8.0) -> None:
        self.allow_private = allow_private
        self.verify_tls = verify_tls
        self.transport = transport
        self.timeout = timeout

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self.timeout, follow_redirects=False, verify=self.verify_tls,
                                 transport=self.transport, headers={"User-Agent": USER_AGENT})

    async def _guard(self, url: str) -> None:
        if self.transport is None:  # tests inject a mock transport and never touch DNS
            await resolve_and_validate(url, self.allow_private)
        else:
            validate_target_url(url, self.allow_private)

    def _result(self, resp: httpx.Response, sent: int = 0, ok: bool | None = None, detail: str | None = None,
                data: list[dict[str, Any]] | None = None) -> ConnectorResult:
        good = (200 <= resp.status_code < 300) if ok is None else ok
        return ConnectorResult(ok=good, connector=self.type_name, status_code=resp.status_code, sent=sent if good else 0,
                               detail=detail or f"HTTP {resp.status_code}" + ("" if good else f": {resp.text[:300]}"),
                               data=data or [])

    async def check(self) -> ConnectorResult:
        raise NotImplementedError

    async def send_alerts(self, alerts: list[dict[str, Any]]) -> ConnectorResult:
        raise ConnectorError(f"{self.type_name} does not accept alerts")

    async def push_indicators(self, stix_objects: list[dict[str, Any]]) -> ConnectorResult:
        raise ConnectorError(f"{self.type_name} does not accept indicator pushes")

    async def pull_indicators(self) -> ConnectorResult:
        raise ConnectorError(f"{self.type_name} does not provide indicator pulls")


# ---------------------------------------------------------------------------------------------------------------------
# Elastic (_bulk into a data stream, ECS 8.11)
# ---------------------------------------------------------------------------------------------------------------------

class ElasticConnector(BaseLiveConnector):
    type_name = "elastic"
    capabilities = frozenset({"alerts"})

    def __init__(self, base_url: str, api_key: str, index: str = "logs-decoyntra.alerts-default", **kw: Any) -> None:
        super().__init__(**kw)
        validate_target_url(base_url, self.allow_private)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._\-]{0,200}", index):
            raise ConnectorError("Invalid Elastic index / data stream name.")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.index = index

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"ApiKey {self.api_key}"}

    async def check(self) -> ConnectorResult:
        url = f"{self.base_url}/"
        await self._guard(url)
        async with self._client() as c:
            resp = await c.get(url, headers=self._headers())
        return self._result(resp)

    async def send_alerts(self, alerts: list[dict[str, Any]]) -> ConnectorResult:
        if not alerts:
            return ConnectorResult(True, self.type_name, "nothing to send")
        url = f"{self.base_url}/{self.index}/_bulk"
        await self._guard(url)
        lines = []
        for a in alerts:
            lines.append(json.dumps({"create": {}}))
            lines.append(json.dumps(to_ecs(canonical_alert(a))))
        body = "\n".join(lines) + "\n"
        async with self._client() as c:
            resp = await c.post(url, content=body, headers={**self._headers(), "Content-Type": "application/x-ndjson"})
        if resp.status_code >= 300:
            return self._result(resp)
        payload = resp.json()
        if payload.get("errors"):
            failed = [i for i in payload.get("items", []) if (i.get("create") or {}).get("error")]
            return self._result(resp, ok=False, detail=f"bulk had {len(failed)} item error(s): "
                                f"{json.dumps(failed[:1])[:300]}")
        return self._result(resp, sent=len(alerts), detail=f"indexed {len(alerts)} ECS alert(s) into {self.index}")


# ---------------------------------------------------------------------------------------------------------------------
# Splunk HTTP Event Collector
# ---------------------------------------------------------------------------------------------------------------------

class SplunkHecConnector(BaseLiveConnector):
    type_name = "splunk_hec"
    capabilities = frozenset({"alerts"})

    def __init__(self, base_url: str, token: str, index: str | None = None,
                 sourcetype: str = "decoyntra:alert", **kw: Any) -> None:
        super().__init__(**kw)
        validate_target_url(base_url, self.allow_private)
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.index = index
        self.sourcetype = sourcetype

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Splunk {self.token}"}

    async def check(self) -> ConnectorResult:
        url = f"{self.base_url}/services/collector/health"
        await self._guard(url)
        async with self._client() as c:
            resp = await c.get(url, headers=self._headers())
        return self._result(resp)

    async def send_alerts(self, alerts: list[dict[str, Any]]) -> ConnectorResult:
        if not alerts:
            return ConnectorResult(True, self.type_name, "nothing to send")
        url = f"{self.base_url}/services/collector/event"
        await self._guard(url)
        events = []
        for raw in alerts:
            a = canonical_alert(raw)
            ev: dict[str, Any] = {"time": _epoch(a["created_at"]), "host": "decoyntra", "source": "decoyntra:sentinel",
                                  "sourcetype": self.sourcetype, "event": a}
            if self.index:
                ev["index"] = self.index
            events.append(json.dumps(ev))
        async with self._client() as c:
            resp = await c.post(url, content="\n".join(events), headers={**self._headers(), "Content-Type": "application/json"})
        return self._result(resp, sent=len(alerts))


# ---------------------------------------------------------------------------------------------------------------------
# Microsoft Sentinel — Azure Monitor Logs Ingestion API (DCE + DCR)
# ---------------------------------------------------------------------------------------------------------------------

class MicrosoftSentinelConnector(BaseLiveConnector):
    type_name = "microsoft_sentinel"
    capabilities = frozenset({"alerts"})
    LOGIN_HOST = "https://login.microsoftonline.com"
    SCOPE = "https://monitor.azure.com//.default"
    API_VERSION = "2023-01-01"

    def __init__(self, azure_tenant_id: str, client_id: str, client_secret: str, dce_endpoint: str,
                 dcr_immutable_id: str, stream_name: str = "Custom-DecoyntraAlerts_CL", **kw: Any) -> None:
        super().__init__(**kw)
        validate_target_url(dce_endpoint, self.allow_private)
        for label, value, pattern in (
            ("azure_tenant_id", azure_tenant_id, r"[0-9a-fA-F-]{36}|[a-zA-Z0-9.\-]{3,120}"),
            ("client_id", client_id, r"[0-9a-fA-F-]{36}"),
            ("dcr_immutable_id", dcr_immutable_id, r"dcr-[0-9a-f]{32}"),
            ("stream_name", stream_name, r"Custom-[A-Za-z0-9_]{1,100}"),
        ):
            if not re.fullmatch(pattern, value):
                raise ConnectorError(f"Invalid {label}.")
        self.azure_tenant_id = azure_tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.dce_endpoint = dce_endpoint.rstrip("/")
        self.dcr_immutable_id = dcr_immutable_id
        self.stream_name = stream_name
        self._token: tuple[str, float] | None = None

    async def _access_token(self, client: httpx.AsyncClient) -> str:
        if self._token and self._token[1] - 60 > time.time():
            return self._token[0]
        resp = await client.post(
            f"{self.LOGIN_HOST}/{quote(self.azure_tenant_id)}/oauth2/v2.0/token",
            data={"grant_type": "client_credentials", "client_id": self.client_id,
                  "client_secret": self.client_secret, "scope": self.SCOPE},
        )
        if resp.status_code != 200:
            raise ConnectorError(f"Entra ID token request failed: HTTP {resp.status_code} {resp.text[:200]}")
        body = resp.json()
        self._token = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
        return self._token[0]

    @staticmethod
    def to_row(a: dict[str, Any]) -> dict[str, Any]:
        return {
            "TimeGenerated": a["created_at"], "AlertId": a["id"], "RuleId": a["rule_id"], "Title": a["title"],
            "Severity": a["severity"], "RiskScore": a["risk_score"], "Confidence": a["confidence"],
            "MitreTechniques": ",".join(a["mitre_mappings"]), "AgentFramework": a["agent_framework"] or "",
            "AgentTier": a["agent_tier"] or "", "AgentCandidates": ",".join(c for c in a["agent_candidates"] if c),
            "SourceIp": a.get("source_ip") or "", "UserAgent": a.get("user_agent") or "",
            "SessionId": a["session_id"], "AssetId": a["asset_id"], "DecoyntraTenantId": a["tenant_id"],
            "Explanation": a["explanation"],
        }

    def _ingest_url(self) -> str:
        return (f"{self.dce_endpoint}/dataCollectionRules/{self.dcr_immutable_id}/streams/{self.stream_name}"
                f"?api-version={self.API_VERSION}")

    async def check(self) -> ConnectorResult:
        await self._guard(self._ingest_url())
        async with self._client() as c:
            await self._access_token(c)
        return ConnectorResult(True, self.type_name, "Entra ID client-credentials token acquired")

    async def send_alerts(self, alerts: list[dict[str, Any]]) -> ConnectorResult:
        if not alerts:
            return ConnectorResult(True, self.type_name, "nothing to send")
        url = self._ingest_url()
        await self._guard(url)
        rows = [self.to_row(canonical_alert(a)) for a in alerts]
        async with self._client() as c:
            token = await self._access_token(c)
            resp = await c.post(url, json=rows, headers={"Authorization": f"Bearer {token}"})
        # The Logs Ingestion API answers 204 No Content on success.
        return self._result(resp, sent=len(rows))


# ---------------------------------------------------------------------------------------------------------------------
# MISP (push events / pull attributes)
# ---------------------------------------------------------------------------------------------------------------------

MISP_PULL_TYPES = ["ip-src", "ip-dst", "domain", "hostname", "url", "user-agent", "sha256", "md5"]
MISP_TYPE_TO_DECOYNTRA = {"ip-src": "ipv4", "ip-dst": "ipv4", "domain": "domain", "hostname": "domain",
                          "url": "url", "user-agent": "user_agent", "sha256": "sha256", "md5": "md5"}
DECOYNTRA_TO_MISP_TYPE = {"ipv4": "ip-src", "ipv6": "ip-src", "domain": "domain", "url": "url",
                          "user_agent": "user-agent", "sha256": "sha256", "md5": "md5",
                          "uri_string": "uri", "http_header": "http-method", "file_name": "filename",
                          "file_path": "filename", "string": "text"}


class MispConnector(BaseLiveConnector):
    type_name = "misp"
    capabilities = frozenset({"alerts", "push_indicators", "pull_indicators"})

    def __init__(self, base_url: str, auth_key: str, distribution: int = 0, pull_tags: list[str] | None = None,
                 pull_last: str = "30d", **kw: Any) -> None:
        super().__init__(**kw)
        validate_target_url(base_url, self.allow_private)
        if distribution not in {0, 1, 2, 3}:
            raise ConnectorError("MISP distribution must be 0-3.")
        if not re.fullmatch(r"\d{1,4}[dhm]", pull_last):
            raise ConnectorError("pull_last must look like 30d / 12h / 90m.")
        self.base_url = base_url.rstrip("/")
        self.auth_key = auth_key
        self.distribution = distribution
        self.pull_tags = pull_tags or []
        self.pull_last = pull_last

    def _headers(self) -> dict[str, str]:
        return {"Authorization": self.auth_key, "Accept": "application/json", "Content-Type": "application/json"}

    async def check(self) -> ConnectorResult:
        url = f"{self.base_url}/servers/getVersion"
        await self._guard(url)
        async with self._client() as c:
            resp = await c.get(url, headers=self._headers())
        return self._result(resp)

    @staticmethod
    def alert_to_event(a: dict[str, Any], distribution: int) -> dict[str, Any]:
        threat_level = {"critical": "1", "high": "1", "medium": "2"}.get(a["severity"], "3")
        attrs: list[dict[str, Any]] = [
            {"type": "text", "category": "Other", "value": f"{a['rule_id']}: {a['explanation'][:900]}", "to_ids": False},
        ]
        if a.get("source_ip"):
            attrs.append({"type": "ip-src", "category": "Network activity", "value": a["source_ip"], "to_ids": True,
                          "comment": "Source of interaction with a DECOYNTRA deception asset"})
        if a.get("user_agent"):
            attrs.append({"type": "user-agent", "category": "Network activity", "value": a["user_agent"][:512],
                          "to_ids": a.get("agent_tier") == "T1"})
        tags = [{"name": "decoyntra"}, {"name": "tlp:amber"}, {"name": "deception:interaction"}]
        tags += [{"name": f'misp-galaxy:mitre-attack-pattern="{t}"'} for t in a["mitre_mappings"][:10]]
        if a.get("agent_framework"):
            tags.append({"name": f"offensive-ai-agent:{a['agent_framework']}"})
        return {"Event": {
            "info": f"DECOYNTRA {a['rule_id']}: {a['title']}"[:250],
            "distribution": str(distribution), "threat_level_id": threat_level, "analysis": "1",
            "date": a["created_at"][:10], "Attribute": attrs, "Tag": tags,
        }}

    async def send_alerts(self, alerts: list[dict[str, Any]]) -> ConnectorResult:
        url = f"{self.base_url}/events/add"
        await self._guard(url)
        sent, last = 0, None
        async with self._client() as c:
            for raw in alerts:
                last = await c.post(url, json=self.alert_to_event(canonical_alert(raw), self.distribution),
                                    headers=self._headers())
                if last.status_code >= 300:
                    return self._result(last)
                sent += 1
        return ConnectorResult(True, self.type_name, f"created {sent} MISP event(s)",
                               status_code=last.status_code if last else None, sent=sent)

    async def push_indicators(self, stix_objects: list[dict[str, Any]]) -> ConnectorResult:
        """Push catalog/tenant indicators as one MISP event (STIX patterns flattened to MISP attributes)."""
        attrs = []
        for obj in stix_objects:
            if obj.get("type") != "indicator":
                continue
            for misp_type, value in indicator_to_misp(obj):
                attrs.append({"type": misp_type, "category": "Network activity", "value": value[:1024],
                              "to_ids": obj.get("confidence", 0) >= 80, "comment": obj.get("name", "")[:250]})
        if not attrs:
            return ConnectorResult(True, self.type_name, "no MISP-representable indicators")
        url = f"{self.base_url}/events/add"
        await self._guard(url)
        event = {"Event": {"info": "DECOYNTRA offensive AI agent indicators", "distribution": str(self.distribution),
                           "threat_level_id": "2", "analysis": "2", "Attribute": attrs[:5000],
                           "Tag": [{"name": "decoyntra"}, {"name": "tlp:clear"}, {"name": "offensive-ai-agent"}]}}
        async with self._client() as c:
            resp = await c.post(url, json=event, headers=self._headers())
        return self._result(resp, sent=len(attrs[:5000]))

    async def pull_indicators(self) -> ConnectorResult:
        url = f"{self.base_url}/attributes/restSearch"
        await self._guard(url)
        query: dict[str, Any] = {"returnFormat": "json", "type": MISP_PULL_TYPES, "to_ids": 1,
                                 "last": self.pull_last, "limit": 1000, "deleted": False}
        if self.pull_tags:
            query["tags"] = self.pull_tags
        async with self._client() as c:
            resp = await c.post(url, json=query, headers=self._headers())
        if resp.status_code >= 300:
            return self._result(resp)
        attrs = (resp.json().get("response") or {}).get("Attribute", [])
        out = []
        for a in attrs:
            itype = MISP_TYPE_TO_DECOYNTRA.get(a.get("type", ""))
            if itype and a.get("value"):
                out.append({"indicator_type": itype, "value": str(a["value"])[:255], "confidence": 0.75,
                            "notes": f"MISP event {a.get('event_id')} {a.get('comment', '')}"[:500]})
        return self._result(resp, data=out, detail=f"pulled {len(out)} attribute(s)")


# ---------------------------------------------------------------------------------------------------------------------
# TAXII 2.1 client (push to / pull from a remote collection)
# ---------------------------------------------------------------------------------------------------------------------

class TaxiiClientConnector(BaseLiveConnector):
    type_name = "taxii_client"
    capabilities = frozenset({"push_indicators", "pull_indicators"})

    def __init__(self, api_root_url: str, collection_id: str, username: str | None = None,
                 password: str | None = None, api_key: str | None = None, **kw: Any) -> None:
        super().__init__(**kw)
        validate_target_url(api_root_url, self.allow_private)
        if not re.fullmatch(r"[A-Za-z0-9\-_.]{1,128}", collection_id):
            raise ConnectorError("Invalid TAXII collection id.")
        self.api_root_url = api_root_url.rstrip("/") + "/"
        self.collection_id = collection_id
        self.auth = httpx.BasicAuth(username, password or "") if username else None
        self.api_key = api_key

    def _headers(self) -> dict[str, str]:
        h = {"Accept": TAXII_MEDIA}
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def _objects_url(self) -> str:
        return f"{self.api_root_url}collections/{self.collection_id}/objects/"

    async def check(self) -> ConnectorResult:
        url = f"{self.api_root_url}collections/{self.collection_id}/"
        await self._guard(url)
        async with self._client() as c:
            resp = await c.get(url, headers=self._headers(), auth=self.auth or httpx.USE_CLIENT_DEFAULT)
        return self._result(resp)

    async def push_indicators(self, stix_objects: list[dict[str, Any]]) -> ConnectorResult:
        url = self._objects_url()
        await self._guard(url)
        async with self._client() as c:
            resp = await c.post(url, json={"objects": stix_objects},
                                headers={**self._headers(), "Content-Type": TAXII_MEDIA},
                                auth=self.auth or httpx.USE_CLIENT_DEFAULT)
        detail = None
        if resp.status_code < 300:
            status = resp.json()
            detail = f"TAXII status {status.get('status')} success={status.get('success_count')} " \
                     f"failure={status.get('failure_count')} pending={status.get('pending_count')}"
        return self._result(resp, sent=len(stix_objects), detail=detail)

    async def pull_indicators(self) -> ConnectorResult:
        url = self._objects_url()
        await self._guard(url)
        out: list[dict[str, Any]] = []
        params: dict[str, str] = {"match[type]": "indicator", "limit": "500"}
        async with self._client() as c:
            for _page in range(10):
                resp = await c.get(url, params=params, headers=self._headers(), auth=self.auth or httpx.USE_CLIENT_DEFAULT)
                if resp.status_code >= 300:
                    return self._result(resp)
                env = resp.json()
                for obj in env.get("objects", []):
                    for itype, value in stix_pattern_to_decoyntra(obj.get("pattern", "")):
                        out.append({"indicator_type": itype, "value": value[:255],
                                    "confidence": min(1.0, float(obj.get("confidence", 70)) / 100),
                                    "notes": f"TAXII {self.collection_id}: {obj.get('name', '')}"[:500]})
                if not env.get("more") or not env.get("next"):
                    break
                params["next"] = str(env["next"])
        return ConnectorResult(True, self.type_name, f"pulled {len(out)} indicator(s)", status_code=200, data=out)


# ---------------------------------------------------------------------------------------------------------------------
# STIX pattern flattening
# ---------------------------------------------------------------------------------------------------------------------

_STIX_EQ = re.compile(r"([a-z0-9\-]+):([A-Za-z0-9_.'\-\[\]]+)\s*=\s*'((?:[^'\\]|\\.)*)'")
_STIX_TO_DECOYNTRA = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain", "url": "url"}
_STIX_TO_MISP = {"ipv4-addr": "ip-src", "ipv6-addr": "ip-src", "domain-name": "domain", "url": "url"}


def _stix_terms(pattern: str) -> list[tuple[str, str, str]]:
    return [(m.group(1), m.group(2), m.group(3).replace("\\'", "'").replace("\\\\", "\\"))
            for m in _STIX_EQ.finditer(pattern or "")]


def stix_pattern_to_decoyntra(pattern: str) -> list[tuple[str, str]]:
    out = []
    for obj_type, prop, value in _stix_terms(pattern):
        if obj_type in _STIX_TO_DECOYNTRA and prop == "value":
            out.append((_STIX_TO_DECOYNTRA[obj_type], value))
        elif obj_type == "network-traffic" and "User-Agent" in prop:
            out.append(("user_agent", value))
        elif obj_type == "file" and prop.startswith("hashes."):
            out.append(("sha256" if "256" in prop else "md5", value))
    return out


def indicator_to_misp(obj: dict[str, Any]) -> list[tuple[str, str]]:
    """Prefer the literal carried in ``x_decoyntra_match`` (regex STIX patterns don't map to MISP attributes)."""
    m = obj.get("x_decoyntra_match")
    if isinstance(m, dict) and m.get("op") in {"equals", "starts_with", "contains"}:
        value = str(m.get("value", ""))
        field_name, kind = m.get("field"), m.get("kind")
        if field_name == "user_agent":
            return [("user-agent", value)]
        if field_name == "ip":
            return [("ip-src", value)]
        if field_name == "uri":
            return [("uri", value)]
        if field_name == "header_name":
            return [("text", f"HTTP header name: {value}")]
        if kind == "DOMAIN":
            return [("url" if "/" in value else "domain", value)]
        return []
    return stix_pattern_to_misp(obj.get("pattern", ""))


def stix_pattern_to_misp(pattern: str) -> list[tuple[str, str]]:
    out = []
    for obj_type, prop, value in _stix_terms(pattern):
        if obj_type in _STIX_TO_MISP and prop == "value":
            out.append((_STIX_TO_MISP[obj_type], value))
        elif obj_type == "network-traffic" and "User-Agent" in prop:
            out.append(("user-agent", value))
        elif obj_type == "file" and prop.startswith("hashes."):
            out.append(("sha256" if "256" in prop else "md5", value))
    return out


# ---------------------------------------------------------------------------------------------------------------------
# Registry / factory
# ---------------------------------------------------------------------------------------------------------------------

CONNECTOR_SPECS: dict[str, dict[str, Any]] = {
    "elastic": {"cls": ElasticConnector, "name": "Elastic Security (ECS _bulk)",
                "config": ["base_url", "index"], "required": ["base_url"], "secrets": ["api_key"], "required_secrets": ["api_key"]},
    "splunk_hec": {"cls": SplunkHecConnector, "name": "Splunk HTTP Event Collector",
                   "config": ["base_url", "index", "sourcetype"], "required": ["base_url"], "secrets": ["token"], "required_secrets": ["token"]},
    "microsoft_sentinel": {"cls": MicrosoftSentinelConnector, "name": "Microsoft Sentinel (Logs Ingestion API)",
                           "config": ["azure_tenant_id", "client_id", "dce_endpoint", "dcr_immutable_id", "stream_name"],
                           "required": ["azure_tenant_id", "client_id", "dce_endpoint", "dcr_immutable_id"],
                           "secrets": ["client_secret"], "required_secrets": ["client_secret"]},
    "misp": {"cls": MispConnector, "name": "MISP (events push / attributes pull)",
             "config": ["base_url", "distribution", "pull_tags", "pull_last"], "required": ["base_url"],
             "secrets": ["auth_key"], "required_secrets": ["auth_key"]},
    "taxii_client": {"cls": TaxiiClientConnector, "name": "TAXII 2.1 remote collection (push / pull)",
                     "config": ["api_root_url", "collection_id", "username"], "required": ["api_root_url", "collection_id"],
                     "secrets": ["password", "api_key"]},
}


def build_connector(connector_type: str, config: dict[str, Any], secrets: dict[str, Any], *,
                    allow_private: bool = False, verify_tls: bool = True,
                    transport: httpx.AsyncBaseTransport | None = None) -> BaseLiveConnector:
    spec = CONNECTOR_SPECS.get(connector_type)
    if spec is None:
        raise ConnectorError(f"Unknown connector type '{connector_type}'.")
    missing = [k for k in spec["required"] if not config.get(k)]
    if missing:
        raise ConnectorError(f"Missing required config: {', '.join(missing)}")
    missing_secrets = [k for k in spec.get("required_secrets", []) if not secrets.get(k)]
    if missing_secrets:
        raise ConnectorError(f"Missing required secret: {', '.join(missing_secrets)}")
    kwargs = {k: v for k, v in config.items() if k in spec["config"] and v not in (None, "")}
    kwargs.update({k: v for k, v in secrets.items() if k in spec["secrets"] and v})
    try:
        return spec["cls"](**kwargs, allow_private=allow_private, verify_tls=verify_tls, transport=transport)
    except (TypeError, ValueError) as exc:
        raise ConnectorError(f"Invalid configuration for {connector_type}.") from exc

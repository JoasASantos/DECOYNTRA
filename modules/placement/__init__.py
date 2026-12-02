"""Intelligent Deception Placement: where to put the next lures so they cover the most risk.

Deterministic and explainable. Every inventory asset gets a risk score from criticality, internet exposure,
environment and open exposures. Lures cover risk in two ways:

- direct: a lure placed for that asset (or a lure of the matching type in the same zone, or a code decoy in that
  repository) covers it fully;
- intercept: a lure on the asset's zone, or on an asset upstream of it in the reachability graph, sits on the
  attacker's path and covers it at half weight.

Placement is a greedy maximum-coverage selection under a lure budget: at each step pick the candidate (asset,
lure type) that adds the most covered risk, then recompute. Greedy is within (1 - 1/e) of optimal for this kind of
monotone submodular objective and, unlike a solver, every pick can be explained in one sentence.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

PLACEMENT_VERSION = "placement-0.1"

CRITICALITY = {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
ENVIRONMENT = {"production": 1.3, "staging": 0.8, "development": 0.6}
INTERCEPT = 0.5

# What lure imitates each kind of asset. ``code_decoy`` means a decoy file proposed to the repository.
LURE_FOR_KIND: dict[str, str] = {
    "web_app": "tpl-http-corp-portal",
    "identity": "tpl-http-corp-portal",
    "api": "tpl-rest-ledger-api",
    "database": "tpl-synthetic-config-vault",
    "secrets_store": "tpl-synthetic-config-vault",
    "cloud_account": "tpl-cloud-metadata-sim",
    "ai_service": "tpl-mcp-agent-lure",
    "docs": "tpl-synthetic-docs-repo",
    "repository": "code_decoy",
}
KINDS = tuple(LURE_FOR_KIND)
AGENT_FAVOURED = {"api", "ai_service"}


@dataclass
class _Asset:
    id: str
    key: str
    name: str
    kind: str
    zone: str
    risk: float
    reasons: list[str]
    downstream: list[str] = field(default_factory=list)  # ids reachable through links
    cover: float = 0.0
    covered_by: list[str] = field(default_factory=list)


def risk_score(a: dict[str, Any], exposures: dict[str, Any], agent_pressure: bool) -> tuple[float, list[str]]:
    reasons: list[str] = []
    crit = a.get("criticality", "medium")
    r = CRITICALITY.get(crit, 2.0)
    if crit in ("high", "critical"):
        reasons.append(f"{crit.capitalize()} asset")
    if a.get("internet_facing"):
        r *= 1.5
        reasons.append("Internet-facing")
    r *= ENVIRONMENT.get(a.get("environment", "production"), 1.0)
    ex = exposures.get(a["key"]) or {}
    open_, kev = int(ex.get("open", 0)), int(ex.get("kev", 0))
    if open_:
        r *= 1 + 0.25 * min(open_, 4) + 0.5 * min(kev, 2)
        reasons.append(f"{open_} open exposure{'s' if open_ != 1 else ''}" + (f", {kev} in CISA KEV" if kev else ""))
    if agent_pressure and a.get("kind") in AGENT_FAVOURED and a.get("internet_facing"):
        r *= 1.2
        reasons.append("Offensive agents active this week")
    return round(r, 2), reasons


def _reach(assets: dict[str, _Asset], links: dict[str, list[str]], key_to_id: dict[str, str]) -> None:
    for a in assets.values():
        seen: set[str] = set()
        q = deque(links.get(a.key, []))
        while q:
            k = q.popleft()
            tid = key_to_id.get(k)
            if tid is None or tid in seen or tid == a.id:
                continue
            seen.add(tid)
            q.extend(links.get(k, []))
        a.downstream = sorted(seen)


def _apply(assets: dict[str, _Asset], target: _Asset, label: str, zone_wide: bool = True) -> None:
    """Cover ``target`` directly and intercept its zone and everything downstream of it."""
    def bump(a: _Asset, v: float) -> None:
        if v > a.cover:
            a.cover = v
        if label not in a.covered_by:
            a.covered_by.append(label)

    bump(target, 1.0)
    for did in target.downstream:
        bump(assets[did], INTERCEPT)
    if zone_wide:
        for a in assets.values():
            if a.zone == target.zone and a.id != target.id:
                bump(a, INTERCEPT)


def _covered(assets: dict[str, _Asset]) -> float:
    return sum(a.risk * a.cover for a in assets.values())


def plan(
    inventory: list[dict[str, Any]],
    lures: list[dict[str, Any]],
    *,
    exposures: dict[str, Any] | None = None,
    code_decoy_repos: set[str] | None = None,
    honeytoken_asset_ids: set[str] | None = None,
    agent_sessions_7d: int = 0,
    budget: int = 5,
    templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Score coverage today and recommend up to ``budget`` placements."""
    exposures = exposures or {}
    code_decoy_repos = {r.lower() for r in (code_decoy_repos or set())}
    templates = templates or {}
    pressure = agent_sessions_7d > 0

    assets: dict[str, _Asset] = {}
    key_to_id: dict[str, str] = {}
    links: dict[str, list[str]] = {}
    for raw in inventory:
        risk, reasons = risk_score(raw, exposures, pressure)
        a = _Asset(id=raw["id"], key=raw["key"], name=raw["name"], kind=raw.get("kind", "web_app"),
                   zone=raw.get("zone") or "default", risk=risk, reasons=reasons)
        assets[a.id] = a
        key_to_id[a.key] = a.id
        links[a.key] = list(raw.get("links") or [])
    _reach(assets, links, key_to_id)
    for a in assets.values():
        n_crit = sum(1 for d in a.downstream if assets[d].risk >= CRITICALITY["high"])
        if n_crit:
            a.reasons.append(f"On the path to {n_crit} high-value asset{'s' if n_crit != 1 else ''}")

    # Coverage from what is already deployed.
    live = [l for l in lures if l.get("lifecycle_status") == "deployed"]
    for l in live:
        tags = l.get("tags") or []
        explicit = {t.split(":", 1)[1] for t in tags if isinstance(t, str) and t.startswith("covers:")}
        for a in assets.values():
            if a.id in explicit or (a.zone == l.get("zone") and LURE_FOR_KIND.get(a.kind) == l.get("template_id")):
                _apply(assets, a, l.get("name", "lure"))
            elif a.zone == l.get("zone"):
                if INTERCEPT > a.cover:
                    a.cover = INTERCEPT
                if l.get("name") not in a.covered_by:
                    a.covered_by.append(l.get("name", "lure"))
    for a in assets.values():
        if a.kind == "repository" and (a.name.lower() in code_decoy_repos or a.key.lower() in code_decoy_repos):
            _apply(assets, a, "code decoy", zone_wide=False)
        if a.id in (honeytoken_asset_ids or set()):
            _apply(assets, a, "honeytoken", zone_wide=False)

    total = sum(a.risk for a in assets.values()) or 1.0
    before = _covered(assets)
    snapshot = {a.id: (a.cover, list(a.covered_by)) for a in assets.values()}

    placements: list[dict[str, Any]] = []
    for _ in range(max(0, budget)):
        best: tuple[float, _Asset] | None = None
        for cand in assets.values():
            if cand.cover >= 1.0:
                continue
            saved = {x.id: (x.cover, list(x.covered_by)) for x in assets.values()}
            _apply(assets, cand, "candidate", zone_wide=LURE_FOR_KIND[cand.kind] != "code_decoy")
            gain = _covered(assets) - before - sum(p["gain"] for p in placements)
            for x in assets.values():
                x.cover, x.covered_by = saved[x.id]
            if gain > 1e-9 and (best is None or gain > best[0] + 1e-9 or (abs(gain - best[0]) <= 1e-9 and cand.name < best[1].name)):
                best = (gain, cand)
        if best is None:
            break
        gain, pick = best
        lure = LURE_FOR_KIND[pick.kind]
        newly = [x.id for x in assets.values() if x.id == pick.id or x.id in pick.downstream or
                 (lure != "code_decoy" and x.zone == pick.zone)]
        why = list(pick.reasons) or ["Uncovered asset"]
        extra = len([i for i in newly if i != pick.id and assets[i].cover < INTERCEPT])
        if extra:
            why.append(f"Also intercepts {extra} other asset{'s' if extra != 1 else ''} in its zone or downstream")
        _apply(assets, pick, f"suggested: {pick.name}", zone_wide=lure != "code_decoy")
        placements.append({
            "rank": len(placements) + 1,
            "asset_id": pick.id,
            "asset_name": pick.name,
            "asset_kind": pick.kind,
            "zone": pick.zone,
            "action": "code_decoy" if lure == "code_decoy" else "deploy_lure",
            "template_id": None if lure == "code_decoy" else lure,
            "template_name": None if lure == "code_decoy" else templates.get(lure, lure),
            "gain": round(gain, 2),
            "gain_pct": round(gain / total * 100, 1),
            "reasons": why,
            "covers": sorted(newly),
        })
    after = _covered(assets)

    out_assets = []
    for a in sorted(assets.values(), key=lambda x: (-x.risk, x.name)):
        cover, by = snapshot[a.id]
        out_assets.append({"id": a.id, "risk": a.risk, "coverage": cover,
                           "status": "covered" if cover >= 1 else "partial" if cover > 0 else "exposed",
                           "covered_by": by, "reasons": a.reasons, "downstream": a.downstream})
    return {
        "version": PLACEMENT_VERSION,
        "coverage": {
            "before_pct": round(before / total * 100, 1),
            "after_pct": round(after / total * 100, 1),
            "total_risk": round(total, 2),
            "assets": len(assets),
            "exposed": sum(1 for a in out_assets if a["status"] == "exposed"),
            "partial": sum(1 for a in out_assets if a["status"] == "partial"),
            "covered": sum(1 for a in out_assets if a["status"] == "covered"),
        },
        "assets": out_assets,
        "placements": placements,
        "method": "Greedy maximum coverage over risk-weighted assets; direct cover 100%, same zone or downstream 50%.",
    }

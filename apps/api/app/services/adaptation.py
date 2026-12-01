"""Recommended deception adaptations: connect what was observed to a concrete change in the deception fabric.

Deterministic and explainable on purpose. Every recommendation carries the evidence it is based on and, when it maps
to a safe, reversible change DECOYNTRA can make itself, an ``action`` the UI can apply after confirmation.
This is the first stage of the closed loop (observe → recommend → approve → apply → measure).
"""

from __future__ import annotations

from typing import Any


def recommend(alert: dict[str, Any], profile: dict[str, Any] | None, lure: dict[str, Any] | None) -> list[dict[str, Any]]:
    recs: list[dict[str, Any]] = []
    rule = alert.get("rule_id", "")
    ca = (lure or {}).get("counter_agent") or {}
    lure_name = (lure or {}).get("name", "this lure")
    label = (profile or {}).get("label")
    agentic = rule.startswith(("SENTINEL-AGENT", "SENTINEL-BEHAV")) or label == "llm_agent_likely"

    if agentic and ca.get("mode") == "observe":
        recs.append({
            "id": "engage-counter-agent",
            "title": f"Engage agents on {lure_name}",
            "rationale": "An offensive agent is active here, but the lure only observes. Tarpit, maze and canaries would cost it "
                         "time and expose credential reuse.",
            "expected_effect": "More agent time burned and cross-session linking through canaries.",
            "priority": "high",
            "action": {"type": "set_counter_agent", "asset_id": lure.get("id"), "config": {**ca, "mode": "engage"}},
        })
    unattributed_agent = rule == "SENTINEL-BEHAV-001" or (label == "llm_agent_likely" and not alert.get("agent_framework"))
    if unattributed_agent and ca.get("mode") == "engage" and not ca.get("behavior_trigger"):
        recs.append({
            "id": "engage-on-behaviour",
            "title": f"Engage agents by behaviour on {lure_name}",
            "rationale": "An agent with no known fingerprint is active here; signature triggers never engage it. "
                         "The benchmark shows behaviour-triggered engagement identifies such agents.",
            "expected_effect": "Unknown or customised agents also get tarpit, maze and canaries, and become classifiable.",
            "priority": "high",
            "action": {"type": "set_counter_agent", "asset_id": lure.get("id"), "config": {**ca, "behavior_trigger": True}},
        })
    if rule == "SENTINEL-CANARY-002":
        recs.append({
            "id": "repo-exposed",
            "title": "Treat the source repository as exposed",
            "rationale": "A credential that only existed in code reached a lure: the repository content left its normal audience.",
            "expected_effect": "Real secrets in that repository are rotated and access to it is reviewed.",
            "priority": "high",
            "action": None,
        })
    if rule == "SENTINEL-CANARY-001":
        recs.append({
            "id": "block-linked-sessions",
            "title": "Push the linked sessions' addresses to enforcement",
            "rationale": "The same actor is operating from several addresses; blocking only one leaves the others active.",
            "expected_effect": "Every address tied to the replayed canary is blocked at the edge or flagged in EDR.",
            "priority": "high",
            "action": {"type": "open_integrations"},
        })
    if label == "automated_scanner" and ca.get("mode") == "engage" and not ca.get("maze", True):
        recs.append({
            "id": "enable-maze",
            "title": f"Enable the maze on {lure_name}",
            "rationale": "A wide, fast scanner is enumerating this lure; maze pages turn every miss into more synthetic surface.",
            "expected_effect": "Scanner time spent on fiction instead of real paths.",
            "priority": "medium",
            "action": {"type": "set_counter_agent", "asset_id": lure.get("id"), "config": {**ca, "maze": True}},
        })
    if not recs:
        why = "Behaviour is still inconclusive" if label in (None, "inconclusive") else "The current lure configuration already fits this activity"
        recs.append({
            "id": "keep-observing",
            "title": "No change recommended yet",
            "rationale": f"{why}; changing the fabric now would be guesswork.",
            "expected_effect": "Recommendation updates as the session produces more evidence.",
            "priority": "low",
            "action": None,
        })
    return recs

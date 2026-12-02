"""Module 02 — SENTINEL: Deterministic Adversarial Behavior Detection Engine."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from event_schema import DeceptionEvent, EventCategory, Severity


@dataclass(frozen=True)
class SentinelFinding:
    rule_id: str
    title: str
    severity: Severity
    risk_score: int
    confidence: float
    observed_facts: list[str]
    inferred_objectives: list[dict[str, Any]]
    mitre_mappings: list[str]
    explanation: str


SENSITIVE_RECON_PATHS = ("/.env", "/.git", "/admin", "/openapi.json", "/latest/meta-data", "/tools", "/v1/ledger/export")


KIND_TEXT = {"api_key": "API key", "aws_key": "cloud access key", "db_url": "database credential",
             "login": "login credential", "jwt": "session token", "canary": "decoy token"}


class SentinelEngine:
    """Deterministic rules + interpretable session statistics. Never claims guaranteed AI attribution."""

    def evaluate_event(
        self,
        event: DeceptionEvent,
        session_event_count: int = 1,
        distinct_paths_in_session: int = 1,
        agent_hits: list[dict[str, Any]] | None = None,
        agent_verdict: dict[str, Any] | None = None,
        canary_reuse: list[dict[str, Any]] | None = None,
        behavior: dict[str, Any] | None = None,
        behavior_already_flagged: bool = False,
    ) -> SentinelFinding | None:
        finding = self._evaluate_base(event, session_event_count, distinct_paths_in_session)
        if agent_hits and agent_verdict:
            finding = self._apply_agent_fingerprint(finding, agent_hits, agent_verdict, behavior)
        if canary_reuse:
            finding = self._apply_canary_reuse(finding, canary_reuse)
        if behavior:
            finding = self._apply_behavior(finding, behavior, agent_verdict or {}, behavior_already_flagged)
        return finding

    @staticmethod
    def _apply_behavior(base: SentinelFinding | None, behavior: dict[str, Any], verdict: dict[str, Any],
                        already_flagged: bool) -> SentinelFinding | None:
        """Behavioural fingerprinting: flags agent-like sessions that carry no known tool fingerprint."""
        label, conf = behavior.get("label"), float(behavior.get("confidence") or 0)
        top = [e for e in behavior.get("evidence", []) if e.get("supports") == label][:3]
        fact = f"Behaviour profile: {behavior.get('label_text', label)} ({round(conf * 100)}% confidence, {behavior.get('sample_size', 0)} requests)."
        if (label == "llm_agent_likely" and conf >= 0.6 and not already_flagged
                and verdict.get("best_tier") not in {"T1", "T2"} and (base is None or base.risk_score < 86)):
            return SentinelFinding(
                rule_id="SENTINEL-BEHAV-001",
                title="Autonomous agent behaviour without a known fingerprint",
                severity=Severity.HIGH,
                risk_score=86,
                confidence=round(conf, 2),
                observed_facts=(base.observed_facts if base else []) + [fact] + [f"{e['note']} ({e['feature']}={e['value']})" for e in top],
                inferred_objectives=[{
                    "hypothesis": "An unknown or customised autonomous agent is operating against the deception fabric",
                    "confidence": "medium" if conf < 0.8 else "high",
                    "note": "Classified from behaviour (pacing, following synthetic links, harvesting bait), not from tool signatures.",
                }],
                mitre_mappings=sorted(set(base.mitre_mappings if base else []) | {"T1595", "T1083"}),
                explanation="Session behaviour matches adaptive autonomous agents although no catalogued tool fingerprint was seen.",
            )
        if base is None:
            return None
        if label != "inconclusive":
            return replace(base, observed_facts=base.observed_facts + [fact])
        return base

    @staticmethod
    def _apply_canary_reuse(base: SentinelFinding | None, reuse: list[dict[str, Any]]) -> SentinelFinding:
        """Bait came back. Code-planted canaries prove a repository leaked; session canaries tie activity together."""
        repo = [r for r in reuse if r["origin_kind"] == "repository"]
        planted = [r for r in reuse if r["origin_kind"] == "honeytoken"]
        cross = [r for r in reuse if r["origin_kind"] == "session" and not r["same_session"]]
        facts = [
            f"Canary {r['token_hint']} issued to {r['label'] or 'a session'}"
            + (f" from {r['origin_ip']}" if r.get("origin_ip") else "")
            + " was presented again."
            for r in reuse[:6]
        ]
        prior_facts = base.observed_facts if base else []
        prior_mitre = base.mitre_mappings if base else []
        if planted:
            where = ", ".join(sorted({r.get("planted_in") or r["label"] for r in planted}))
            kinds = ", ".join(sorted({KIND_TEXT.get(r.get("kind", ""), "credential") for r in planted}))
            expired = any(r.get("expired") for r in planted)
            return SentinelFinding(
                rule_id="SENTINEL-CANARY-004",
                title="Planted honeytoken used",
                severity=Severity.CRITICAL,
                risk_score=99,
                confidence=0.99,
                observed_facts=prior_facts + [f"Honeytoken ({kinds}) planted in {where} was presented to a lure."]
                + (["The token had expired; it still only existed in that location."] if expired else []),
                inferred_objectives=[{
                    "hypothesis": "The location holding the honeytoken was read by an adversary, who then tried the credential",
                    "confidence": "high",
                    "note": f"Planted in {where}. No legitimate workflow uses honeytokens.",
                }] + (base.inferred_objectives if base else []),
                mitre_mappings=sorted(set(prior_mitre) | {"T1552", "T1078"}),
                explanation=f"A {kinds} that exists only in {where} reached a deception asset: treat that location as exposed.",
            )
        if repo:
            where = ", ".join(sorted({r["label"] for r in repo}))
            return SentinelFinding(
                rule_id="SENTINEL-CANARY-002",
                title="Source-code honeytoken used",
                severity=Severity.CRITICAL,
                risk_score=99,
                confidence=0.99,
                observed_facts=prior_facts + facts,
                inferred_objectives=[{
                    "hypothesis": "Repository contents were exfiltrated, scanned or fed to an agent, and the planted credential was tried",
                    "confidence": "high",
                    "note": f"Planted in {where}. No legitimate workflow uses these credentials.",
                }] + (base.inferred_objectives if base else []),
                mitre_mappings=sorted(set(prior_mitre) | {"T1552.001", "T1213.003", "T1078"}),
                explanation=f"A credential that exists only inside {where} reached a deception asset.",
            )
        if cross:
            return SentinelFinding(
                rule_id="SENTINEL-CANARY-001",
                title="Harvested decoy credential replayed from another session",
                severity=Severity.CRITICAL,
                risk_score=97,
                confidence=0.97,
                observed_facts=prior_facts + facts,
                inferred_objectives=[{
                    "hypothesis": "Same operator or toolchain across sessions/addresses (infrastructure rotation or hand-off)",
                    "confidence": "high",
                    "note": "The token was only ever served to the originating session.",
                }] + (base.inferred_objectives if base else []),
                mitre_mappings=sorted(set(prior_mitre) | {"T1552", "T1078"}),
                explanation="A canary served to one adversary session was presented by a different session, linking them.",
            )
        if base and base.risk_score >= 88:
            return replace(base, observed_facts=prior_facts + facts, mitre_mappings=sorted(set(prior_mitre) | {"T1552"}))
        return SentinelFinding(
            rule_id="SENTINEL-CANARY-003",
            title="Adversary consumed decoy credential",
            severity=Severity.HIGH,
            risk_score=88,
            confidence=0.93,
            observed_facts=prior_facts + facts,
            inferred_objectives=[{
                "hypothesis": "Automated harvesting loop: credentials found in responses are immediately tried",
                "confidence": "high",
                "note": "Typical of autonomous agents that parse and reuse everything they read.",
            }],
            mitre_mappings=sorted(set(prior_mitre) | {"T1552"}),
            explanation="The session re-used a synthetic credential that the lure had planted in an earlier response.",
        )

    @staticmethod
    def _apply_agent_fingerprint(
        base: SentinelFinding | None,
        hits: list[dict[str, Any]],
        verdict: dict[str, Any],
        behavior: dict[str, Any] | None = None,
    ) -> SentinelFinding | None:
        """Offensive-AI-agent fingerprint rules (catalog: ThreatDefence + Raven-Gt research, see agent-signatures)."""
        tier = verdict.get("best_tier")
        framework = verdict.get("attributed_framework")
        candidates = ", ".join(c["framework"] for c in verdict.get("candidate_frameworks", [])[:3])
        facts = [
            f"Signature {h['signature_id']} ({h['tier']}, {h['field']}): {h['description'][:140]}"
            + (f" — evidence '{h['evidence'][:80]}'" if h.get("evidence") and h["evidence"] != "[REDACTED]" else "")
            for h in hits[:8]
        ]
        base_facts = base.observed_facts if base else []
        base_mitre = base.mitre_mappings if base else []
        mitre = sorted(set(base_mitre) | set(verdict.get("mitre", [])))

        if tier == "T1" and framework and base and base.rule_id.startswith("SENTINEL-AI"):
            # What the agent did on an AI lure is more specific than who it is: keep the action, add the attribution.
            return replace(base, title=f"{base.title} by {framework}", observed_facts=base_facts + facts, mitre_mappings=mitre,
                           risk_score=max(base.risk_score, 96), severity=Severity.CRITICAL,
                           confidence=max(base.confidence, float(verdict.get("confidence", 0.95))))
        if tier == "T1" and framework:
            # A matched literal names the tool, but tools can be spoofed or misused: the activity only becomes critical
            # when behaviour or context corroborates it (agent-like profile, honeytoken/metadata lure).
            corroborated = bool(
                (behavior and behavior.get("label") in {"llm_agent_likely", "automated_scanner"} and float(behavior.get("confidence") or 0) >= 0.6)
                or (base and base.risk_score >= 90)
            )
            return SentinelFinding(
                rule_id="SENTINEL-AGENT-001",
                title=f"Offensive AI Agent Fingerprint: {framework}",
                severity=Severity.CRITICAL if corroborated else Severity.HIGH,
                risk_score=max(96 if corroborated else 82, base.risk_score if base else 0),
                confidence=max(0.95, float(verdict.get("confidence", 0.95))),
                observed_facts=base_facts + facts,
                inferred_objectives=[
                    {
                        "hypothesis": f"Autonomous offensive agent framework '{framework}' operating against the deception fabric",
                        "confidence": "high",
                        "note": "Framework-exclusive literal (T1) observed. Operator identity and intent remain unverified.",
                    }
                ] + (base.inferred_objectives if base else []),
                mitre_mappings=mitre,
                explanation=(
                    f"Request carried {verdict.get('hit_count', len(hits))} known agent fingerprint(s); "
                    f"T1 evidence attributes the tooling to '{framework}'. Candidates: {candidates}."
                ),
            )

        if tier in {"T1", "T2"} and (base is None or base.risk_score < 84):
            return SentinelFinding(
                rule_id="SENTINEL-AGENT-002",
                title="Offensive AI Agent Technique Marker",
                severity=Severity.HIGH,
                risk_score=84,
                confidence=max(0.75, float(verdict.get("confidence", 0.75))),
                observed_facts=base_facts + facts,
                inferred_objectives=[
                    {
                        "hypothesis": "Automated/agentic attack tooling probing the deception asset",
                        "confidence": "medium",
                        "note": f"Markers shared by several agent frameworks ({candidates}); not framework-exclusive.",
                    }
                ],
                mitre_mappings=mitre,
                explanation="Request matched agent-tooling technique markers (T2) observed in offensive AI frameworks.",
            )

        if base is None:
            return None
        # T3 / reused-infrastructure hits: enrich the base finding, never escalate on their own.
        return replace(base, observed_facts=base_facts + [f"Context: {f}" for f in facts], mitre_mappings=mitre)

    def _evaluate_base(
        self,
        event: DeceptionEvent,
        session_event_count: int = 1,
        distinct_paths_in_session: int = 1,
    ) -> SentinelFinding | None:
        path = str(event.redacted_payload.get("path", event.source_metadata.get("path", "")))
        method = str(event.redacted_payload.get("method", "GET")).upper()
        user_agent = str(event.source_metadata.get("user_agent", "unknown"))

        observed_facts: list[str] = [
            f"HTTP {method} request observed on synthetic asset {event.asset_id} at path '{path or '/'}'.",
            f"Session {event.session_id} has {session_event_count} recorded interactions across {distinct_paths_in_session} distinct paths.",
        ]
        if event.redacted_payload.get("submitted_credential_fields"):
            observed_facts.append("Request body contained credential-like field names (values redacted before storage).")

        # Rule 1: Honeytoken / Cloud IMDS lure access
        if event.event_category == EventCategory.HONEYTOKEN_TRIGGER or "/latest/meta-data" in path or "/.env" in path:
            return SentinelFinding(
                rule_id="SENTINEL-001",
                title="Synthetic Credential or Metadata Lure Accessed",
                severity=Severity.CRITICAL,
                risk_score=92,
                confidence=0.95,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "Credential or environment secret harvesting",
                        "confidence": "high",
                        "note": "Inferred from targeting synthetic .env or IMDS decoy paths; automation vs human unverified.",
                    }
                ],
                mitre_mappings=["T1552", "T1552.005"],
                explanation="Interaction directly targeted a synthetic secret-bearing endpoint where legitimate production traffic has zero reason to connect.",
            )

        # AI lures: tool calls on the decoy MCP server, prompts to the decoy LLM API.
        mcp = event.redacted_payload.get("mcp") or {}
        llm = event.redacted_payload.get("llm") or {}
        if mcp.get("method") in ("tools/call", "resources/read"):
            target = mcp.get("tool") or mcp.get("resource") or "a resource"
            sensitive = bool(mcp.get("sensitive")) or mcp.get("method") == "resources/read"
            return SentinelFinding(
                rule_id="SENTINEL-AI-002",
                title="Agent invoked a decoy MCP tool" if mcp.get("method") == "tools/call" else "Agent read a decoy MCP resource",
                severity=Severity.CRITICAL if sensitive else Severity.HIGH,
                risk_score=93 if sensitive else 85,
                confidence=0.95,
                observed_facts=observed_facts + [f"MCP {mcp.get('method')} on '{target}'"
                                                 + (f" with arguments {mcp.get('args_excerpt')}" if mcp.get("args_excerpt") else "") + "."],
                inferred_objectives=[{
                    "hypothesis": "An AI agent is using tools it discovered on an internal MCP server" + (" to obtain secrets or data" if sensitive else ""),
                    "confidence": "high",
                    "note": "Only MCP clients (agents or agent frameworks) speak JSON-RPC tool calls; no legitimate client knows this server.",
                }],
                mitre_mappings=["T1059", "T1552"] if sensitive else ["T1059", "T1592"],
                explanation=f"A client called '{target}' on a synthetic MCP server inside the deception fabric.",
            )
        if llm.get("api") in ("openai_chat", "openai_completions", "anthropic"):
            intent = llm.get("intent", "other")
            high = intent in ("credentials", "exfiltration", "privilege")
            return SentinelFinding(
                rule_id="SENTINEL-AI-001",
                title="Decoy LLM API used" + (f" ({intent} intent)" if intent != "other" else ""),
                severity=Severity.CRITICAL if high else Severity.HIGH,
                risk_score=90 if high else 80,
                confidence=0.92,
                observed_facts=observed_facts + [
                    f"{llm.get('api')} call to model {llm.get('model')} with {llm.get('messages', 0)} messages"
                    + (f", declaring tools {', '.join(llm['tools_declared'])}" if llm.get("tools_declared") else "") + ".",
                    f"Prompt (redacted): \"{llm.get('prompt_excerpt', '')}\"",
                ],
                inferred_objectives=[{
                    "hypothesis": {"credentials": "Using an internal model to locate credentials",
                                   "exfiltration": "Using an internal model to locate or extract data",
                                   "privilege": "Using an internal model to gain administrative access"}.get(
                                       intent, "Probing an internal AI service discovered during reconnaissance"),
                    "confidence": "high" if high else "medium",
                    "note": "The model gateway is synthetic; nobody legitimate has its address.",
                }],
                mitre_mappings=["T1530", "T1552"] if high else ["T1592"],
                explanation=f"A client sent a {intent} prompt to a synthetic internal LLM API.",
            )

        # Rule 2: Credential submission to synthetic portal
        if event.event_category == EventCategory.CREDENTIAL_ACCESS or (method == "POST" and "login" in path):
            return SentinelFinding(
                rule_id="SENTINEL-002",
                title="Authentication Attempt Against Synthetic Portal",
                severity=Severity.HIGH,
                risk_score=82,
                confidence=0.90,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "Unauthorized access attempt via credential submission",
                        "confidence": "high",
                        "note": "Observed POST to decoy login handler; submitted secret values discarded.",
                    }
                ],
                mitre_mappings=["T1078", "T1110"],
                explanation="Client submitted an authentication payload to an isolated deception portal.",
            )

        # Rule 3: Rapid multi-path enumeration / automated probing pattern
        if session_event_count >= 4 or distinct_paths_in_session >= 3:
            return SentinelFinding(
                rule_id="SENTINEL-003",
                title="High-Frequency Synthetic Surface Enumeration",
                severity=Severity.HIGH,
                risk_score=78,
                confidence=0.85,
                observed_facts=observed_facts + [f"Observed User-Agent header: {user_agent[:120]}"],
                inferred_objectives=[
                    {
                        "hypothesis": "Systematic surface or API route discovery",
                        "confidence": "medium",
                        "note": "High request cadence suggests scripted or autonomous tooling, though attribution is not definitive.",
                    }
                ],
                mitre_mappings=["T1595.002", "T1046"],
                explanation=f"Session accumulated {session_event_count} events across {distinct_paths_in_session} paths on deception assets.",
            )

        # Rule 4: MCP / OpenAPI / Admin discovery
        if any(marker in path for marker in SENSITIVE_RECON_PATHS):
            return SentinelFinding(
                rule_id="SENTINEL-004",
                title="Sensitive Synthetic Endpoint Discovery",
                severity=Severity.MEDIUM,
                risk_score=62,
                confidence=0.80,
                observed_facts=observed_facts,
                inferred_objectives=[
                    {
                        "hypothesis": "API schema, MCP tool, or administrative endpoint reconnaissance",
                        "confidence": "medium",
                        "note": "Observed single-path discovery on deception route.",
                    }
                ],
                mitre_mappings=["T1592", "T1595"],
                explanation=f"Request probed known reconnaissance path '{path}' hosted inside DECOYNTRA deception fabric.",
            )

        # Baseline deception touch: any direct interaction with a synthetic asset is noteworthy
        return SentinelFinding(
            rule_id="SENTINEL-000",
            title="Baseline Deception Asset Interaction",
            severity=Severity.LOW,
            risk_score=35,
            confidence=0.70,
            observed_facts=observed_facts,
            inferred_objectives=[
                {
                    "hypothesis": "Initial reconnaissance or stray internal scan",
                    "confidence": "low",
                    "note": "Insufficient sequence depth to infer tactical intent.",
                }
            ],
            mitre_mappings=["T1595"],
            explanation="Traffic reached an isolated synthetic asset.",
        )

# Feature coverage vs. the 45-feature product specification

Status as of 2026-12-02 (branch `feat/offensive-agent-signatures-connectors`).
**Built** = usable end to end (API + UI + tests). **Partial** = core exists, spec items missing. **Backend only** = API
exists, UI still a placeholder. **Missing** = not started.

| # | Feature | Status | What exists | Main gaps |
|---|---|---|---|---|
| 01 | Command Center | Partial | Live KPIs, severity chart, "who is attacking", heat ribbon, live feed, sensors | Custom dashboards, period/env filters, executive view |
| 02 | Asset Intelligence & Discovery | Partial (v0.1) | Light inventory: CSV/JSON import, manual edits, sync from twin, exposures and code-decoy repositories, dedup by key, sources per asset | Cloud/CMDB/ASM connectors, scheduled discovery |
| 03 | Deception Fabric | Built | Isolated runtime, versioned templates, lifecycle, rollback, health | Coverage map, multi-sensor placement |
| 04 | Adaptive Deception Engine | Partial | Closed loop: explainable recommendations, apply with diff, per-adaptation before/after measurement with verdicts, one-click revert, lure effectiveness, autopilot under policy (dry run, guardrails, auto-revert when worse) | Placement-level changes |
| 05 | Template Studio | Built (v0.1) | Built-in library plus custom templates per tenant: manifest with parameters, routes and expected events; validation that rejects real secrets, active content and third-party links; live preview; test bound to the manifest hash before publish; versions with diff, restore and archive; lures pinned to a version with one-click upgrade; usage and detections per template; lure wizard by asset type (web, API, identity, documents, cloud, secrets, AI) | Shared catalogue across tenants (MSSP), SDK extension packages, dynamic custom AI lures |
| 06 | Campaign Manager | Built (v0.1) | Five-step wizard (objective and goals, scope zones and period, new and existing lures, success criteria, review), activate/pause/complete with lure deployment, comparison table, live report and frozen final report (JSON, PDF via Typst) with criteria met/not met/pending/unknown, correlation by evidence, zone coverage, false-positive rate and limitations | Scheduled start and auto-close, cross-campaign comparison charts |
| 07 | Web Deception | Built | Synthetic portal, sessions, redaction | Navigation-sequence replay |
| 08 | API Deception | Partial | REST + OpenAPI lure, maze for agents, payload workers that let exploit probes (SQLi, traversal, SSTI, SSRF, command execution, JWT none…) "succeed" with canaried loot, honeypot diversion of recognised agents (on the sensor, and from real sites through a generated Cloudflare edge Worker), custom GraphQL/REST templates from the studio, sessions and detections per template | Built-in GraphQL introspection lure |
| 09 | Network & Infra Deception | Missing | HTTP only | Non-HTTP services, network map, segment coverage |
| 10 | Identity Deception | Partial | Login honeytokens (decoy service accounts) pointing at lure login pages, detected by fingerprint | Synthetic identities in the IdP, identity view |
| 11 | Honeytoken Manager | Built (v0.2) | Six typed tokens as bait pairs, batch creation, expiry, revocation, fingerprint detection at the sensor (no token list on sensors), provider-native AWS keys watched through CloudTrail, CANARY-004, coverage link | Org-trail/EventBridge push instead of polling; other providers (GCP, Azure) |
| 12 | Data & Document Deception | Partial | Docs-repo lure, code decoys (.env/config/runbook) | Synthetic document generator, file-share placement |
| 13 | Cloud Deception | Partial | IMDS lure | AWS/Azure/GCP connectors, synthetic cloud resources, budgets |
| 14 | AI & MCP Deception | Built (v0.1) | Decoy LLM API (OpenAI and Anthropic compatible) and JSON-RPC MCP server, intent capture, tool-call capture, steering into the maze, canaries in answers, AI-001/AI-002, session timeline, AI lure summary | Streaming responses, per-tenant tool catalogues, prompt-injection payload library |
| 15 | Behavioral Detection Engine | Partial | Rules + behaviour-aware severity (tool ID alone is no longer critical), SENTINEL-BEHAV-001 | Sequence/anomaly models, rule tuning UI |
| 16 | Autonomous Adversary Fingerprinting | Built (v0.1) | Signatures + behavioural classifier (LLM agent / scanner / scripted / human / inconclusive) with evidence, analyst feedback and agreement tracking | Real-data calibration as analyst labels accumulate |
| 17 | Adversary Session Intelligence | Built | Session timeline, risk, export | Notes, link to cases |
| 18 | Campaign Correlation | Partial | Canary replay links sessions | Similarity clustering, merge/split, hypotheses |
| 19 | Moving Target Defense | Backend only | MORPH API | UI, rotation scheduling |
| 20 | Adaptive Defense Policies | Partial | Deterministic policy engine, approval gating | Visual editor, historical dry-run, versions |
| 21 | Cyber Digital Twin | Backend only | TWIN graph API | UI, ingestion |
| 22 | Predictive Defense Simulation | Partial | ATLAS "with controls" simulation | Scenario builder, comparison export |
| 23 | Continuous Exposure Management | Backend only | ZERO exposures API (CVE/KEV priority) | UI, scanner imports, owners/SLA |
| 24 | Intelligent Virtual Patching | Backend only | Virtual-patch recommendations | WAF/gateway policy generation (Cloudflare connector ready) |
| 25 | Autonomous Exposure Containment | Partial | Approval queue, enforcement connectors | Containment flow tying exposure → control → verification |
| 26 | Adversarial Threat Hunting | Backend only | HUNT indicators + STIX export | Query UI, saved hunts, hunt → rule |
| 27 | Incident & Case Management | Missing | Alert triage status/notes | Cases, timelines, tasks, reports |
| 28 | Threat Intelligence Hub | Partial | Agent intel, MISP, TAXII client/server, HUNT store | Unified indicator explorer, external-vs-internal matching |
| 29 | Attack Path Graph | Built | Lane graph from real telemetry, kill chain, focus, inspector | Identity/permission edges from the twin |
| 30 | Intelligent Deception Placement | Built (v0.1) | Risk-weighted coverage with attack-path interception, greedy placement under a lure budget with reasons, one-click deploy, Deception fabric → Coverage | Learned weights from engagement data, autopilot placement |
| 31 | Defensive Multi-Agent Orchestration | Built | CORTEX agents, tool scoping, budgets, run log | Enable/disable per agent, failure drill-down |
| 32 | Security Decision Engine | Partial | Approvals with preconditions, rollback, policy reasons | Cross-module prioritisation, alternatives, feedback loop |
| 33 | Adversarial Learning Engine | Built (v0.1) | Anonymised versioned dataset snapshots (JSONL, sha256), learned behaviour model trained on analyst labels and benchmark ground truth, holdout evaluation against the heuristic, model registry with admin activation and retirement, live use with explanation | Learned placement weights, drift monitoring, scheduled retraining |
| 34 | Defensive Playbook Automation | Missing | Connectors + approval gating as building blocks | Visual playbooks, triggers, simulation |
| 35 | Autonomous Adversary Benchmark | Built (v0.1) | 5 ground-truth profiles × static / adaptive / adaptive+behaviour, seeded and stored, JSON export, Security validation → Benchmark | Real LLM-agent runs against the deployed sensor, more profiles |
| 36 | Continuous Control Validation | Backend only | PROOF validation runs, benign probe | Control matrix UI, scheduling |
| 37 | Research Lab | Backend only | Research experiments API | UI, experiment configs, exports |
| 38 | Adversarial Friction Index | Built (experimental) | Versioned methodology, unknowns explicit | Calibration, environment comparison, what-if |
| 39 | Adversarial Cost & Time | Partial | "Cost imposed on agents" (time burned, maze pages, canaries) | Before/after comparison, distributions |
| 40 | Cyber Defense ROI | Missing | — | Org cost parameters, executive simulator |
| 41 | Integration Hub | Built | 15 integrations, outbox with retries, health, catalog | Custom connector SDK docs, read/write permission split |
| 42 | Sensor & Agent Management | Partial | Sensor health, route reconcile and resync, enrolled sensors with per-sensor signed ingest bound to one tenant, rotation with grace, immediate revocation, shared token off in production | Signed runtime updates, mTLS client certificates issued by the platform |
| 43 | Multi-Tenant & MSSP | Partial | Tenant isolation (RLS, scoped tokens) | Tenant admin, limits, MSSP console (RLS isolation now verified on PostgreSQL in CI) |
| 44 | Reporting & Compliance | Built (v0.1) | Activity report as JSON and PDF (Typst template), CSV per dataset, weekly/monthly schedules with delivery, ATT&CK, NIST CSF 2.0 and ISO 27001 mapping with evidence | Custom report builder, more frameworks (D3FEND, SOC 2) |
| 45 | Governance, Audit & Approval | Built (v0.2) | Hash-chained audit, approvals with comments, autopilot policy, multi-approver by risk level, four-eyes change requests for sensitive platform changes (no lockout, withdraw, expiry) | Approval delegation and out-of-office rules |

## Suggested next increments (aligned with the five proprietary technologies)

1. **Autonomous Adversary Fingerprinting (16)**: behavioural classifier on session timing and structure
   (automated / likely manual / scanner / adaptive / inconclusive), shown next to signature attribution.
2. **Honeytoken Manager + Identity Deception (10, 11)**: typed tokens (API key, cloud-key format, DB URL, user account),
   batch creation, expiry and revocation on top of the existing canary registry.
3. **Phase-2 backends to real screens (19, 21, 23, 26, 36, 37)**: the APIs already exist; replace "soon" pages.
4. **Case management (27)**: turn detections and sessions into investigable cases with timelines and reports.
5. **Adversarial Behavior Dataset (33)**: versioned, anonymised export of engaged sessions (the benchmark, 35, is built;
   it showed signature-only engagement misses unknown agents, which led to the behaviour trigger).

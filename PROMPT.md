# DECOYNTRA — Context Prompt for LLMs

Paste this file (or point your LLM/agent at it) before asking questions about, or making changes to, DECOYNTRA.
It explains what the platform is, how it is built, how data flows, and the rules to follow when working on it.

---

## 1. What DECOYNTRA is

DECOYNTRA (`decoyntra.io`) is an AI-native, multi-tenant **Adaptive Cyber Deception Platform**. It places synthetic
lures (fake web portals, REST APIs, cloud metadata endpoints, LLM APIs, MCP servers, honeytokens, decoy files in
repositories) inside authorized environments, observes whoever touches them, and uses that signal to:

1. **Detect** human and autonomous adversaries, with emphasis on **offensive AI agents** (ARTEX, PentAGI, HexStrike,
   NeuroSploit, CyberStrikeAI, ...). Real users never touch a lure, so any interaction is high-signal.
2. **Understand** them: session timelines, behaviour classification, attack graph, ATT&CK mapping.
3. **Deceive and delay** them: tarpits, endless synthetic API mazes, canary credentials, exploits that "succeed"
   with canaried loot, diversion into a honeypot.
4. **Contain** them: approvals-gated actions, SIEM/TI fan-out, Cloudflare IP lists, CrowdStrike IOCs.

Thesis: *an agent that fights offensive agents*. The platform is defensive only and every action is bounded by
policy, approvals and an audit trail.

## 2. Architecture (two planes)

```
Browser (React SPA, apps/web) ──► FastAPI Control Plane (apps/api) ──► PostgreSQL 16 (RLS) / Redis Streams
                                        ▲  HTTPS + sensor token (UNTRUSTED input)
Adversary ──► Isolated Deception Runtime (services/deception-runtime)   [sensor / data plane]
              Deployment Controller (services/deployment-controller)    [starts/stops runtimes]
```

- **Control plane** (`apps/api`): FastAPI, SQLAlchemy 2.0, Alembic, Argon2id + JWT (30 min access, rotating refresh
  tokens with reuse detection, httpOnly cookie, CSRF), RBAC, hash-chained audit log, Prometheus metrics, WebSocket
  telemetry at `/ws/telemetry`. API prefix is `/api/v1`; OpenAPI docs at `/docs`. TAXII 2.1 lives at `/taxii2/`
  (outside the prefix).
- **Worker** (`apps/worker`): background jobs (outbox delivery, reports, etc.).
- **Data plane** (`services/deception-runtime`): synthetic HTTP/REST/IMDS/LLM/MCP lures. Runs non-root (uid 10001),
  `read_only`, `cap_drop: ALL`, deny-by-default egress (`internal: true` network), **no DB or Redis credentials**.
  Redacts secrets submitted to lures **before** events leave the sensor. Catch-all route handles lure traffic;
  internal endpoints: `/healthz`, `/metrics`, `/_internal/routes`, `/_internal/diversions`.
- **Deployment controller** (`services/deployment-controller`): authenticated by `CONTROLLER_TOKEN`.
- **UI** (`apps/web`): React + TypeScript + Vite + Tailwind + Recharts + React Flow + TanStack Query. Dark
  (`#090E17` / `#111B29` / `#4CE8CA`) and light themes. Routes are defined in `apps/web/src/routes.tsx`
  (default route `command-center`).

## 3. Repository map

| Path | Purpose |
|---|---|
| `apps/api/app/` | `core/` (config, security, observability), `db/` (models), `routers/`, `schemas/`, `services/`, `reports/`, `ws/` |
| `apps/api/alembic/versions/` | Migrations (`0001_initial_rls`, `0002_refresh_tokens`, ...) |
| `apps/web/src/` | `pages/`, `components/`, `hooks/`, `lib/api.ts` (client with auto refresh on 401), `routes.tsx` |
| `modules/<name>/` | Pure-Python engines, one per product module (see section 5) |
| `packages/event-schema` | `DeceptionEvent`, `EventCategory`, `Severity`, sensor auth |
| `packages/deception-sdk` | Templates, honeytokens, AI lures (LLM/MCP), counter-agent engine, edge Worker and payload-worker generators |
| `packages/agent-signatures` | ~1,100 offensive-agent fingerprints, STIX export (see `NOTICE.md` for licences) |
| `packages/integration-sdk` | Elastic, Splunk, Sentinel, MISP, TAXII, Slack, Teams, PagerDuty, Jira, webhooks, Cloudflare, CrowdStrike |
| `packages/policy-engine` | Deterministic policy and approval gating |
| `infrastructure/docker/` | `docker-compose.yml` + one Dockerfile per service; Prometheus and Grafana under `infrastructure/monitoring/` |
| `scripts/` | dev launchers, Postgres backup/restore, signature import/mining, attack simulators, seed data |
| `tests/` | pytest (`e2e/`, `security/`, ...) |
| `docs/` | PRD, architecture, threat model, DB/API contracts, roadmap, `06-feature-coverage.md` (45-feature status) |

## 4. Core data flow

1. A **sensor** (deception runtime) serves a lure. Request arrives from an adversary.
2. **Sensor-side, pre-redaction matching** against agent fingerprints. Some fingerprints are frameworks' own canary
   credentials, which redaction would erase. Only **signature IDs** leave the sensor.
3. Sensor redacts secrets and posts a `DeceptionEvent` to the control plane (`/api/v1/ingest/...` or sensor routes)
   with a signed per-sensor token bound to **one tenant**. The control plane treats all of it as untrusted: it
   resolves signature IDs from its own catalog (unknown IDs dropped) and re-matches redacted telemetry.
4. **SENTINEL** evaluates the event and session, producing findings/alerts with severity, risk score, confidence,
   observed facts, inferred objectives and MITRE mappings.
5. Alerts are stored, pushed live over WebSocket, and fanned out through the **durable outbox** to connectors at or
   above each connector's `min_severity` (exponential backoff, dead-letter, never silently dropped).
6. **MIRAGE** / **CORTEX** read telemetry and propose adaptations. Sensitive ones go through approvals; the
   **autopilot** may apply low-risk ones under policy guardrails and auto-revert if the measured effect is worse.

Event categories: `reconnaissance`, `credential_access`, `discovery`, `api_enumeration`, `exploit_attempt`,
`honeytoken_trigger`, `runtime_health`. Severities: `low`, `medium`, `high`, `critical`.

## 5. Modules (product codes)

| Code | Module | Location | State |
|---|---|---|---|
| 01 | **MIRAGE** adaptive deception engine, template studio, campaigns, edge diversion | `modules/mirage`, routers `mirage`, `adaptations`, `autopilot`, `templates`, `campaigns`, `edge` | Active |
| 02 | **SENTINEL** deterministic behaviour detection and behaviour classifier | `modules/sentinel` (+ `behavior.py`) | Active |
| 03 | **MORPH** moving-target defense, drift findings | `modules/morph`, `/morph` | Backend |
| 04 | **TWIN** cyber digital twin (graph) | `modules/twin`, `/twin` | Backend |
| 05 | **ZERO** exposure containment, CVE/KEV priority, virtual patches | `modules/zero`, `/zero` | Backend |
| 06 | **HUNT** threat hunting, ATT&CK coverage, STIX 2.1 export | `modules/hunt`, `/hunt` | Backend |
| 07 | **ATLAS** attack path and risk graph, "with controls" simulation | `modules/atlas`, `/atlas` | Backend (graph UI built) |
| 08 | **CORTEX** provider-independent defensive AI with deterministic fallback; recommendation-only | `modules/cortex`, `/cortex` | Active |
| 09 | **PROOF** continuous validation, scenario replay, benign probe, benchmark | `modules/proof`, `/proof`, `/validation/benchmarks` | Backend + benchmark UI |
| 10 | **FRICTION** Adversarial Friction Index (experimental; weights in `AFI_WEIGHTS`, unknowns explicit) | `modules/friction` | Experimental |
| - | **Learning** behaviour classifier trained on analyst labels, holdout-evaluated against the heuristic, model registry | `modules/learning`, `/learning` | Built |
| - | **Placement** risk-weighted greedy max-coverage lure placement, explainable | `modules/placement` | Built |

`docs/06-feature-coverage.md` is the source of truth for what is Built / Partial / Backend-only / Missing.

## 6. Key concepts

- **Lure templates** (`tpl-http-corp-portal`, `tpl-rest-ledger-api`, `tpl-cloud-metadata-sim`, `tpl-mcp-agent-lure`,
  `tpl-llm-api-lure`, plus tenant custom templates). Custom templates have a manifest (parameters, routes, expected
  events); validation rejects real secrets, active content and third-party links; publishing requires a test bound
  to the manifest hash; lures pin a version with one-click upgrade.
- **Honeytokens**: six typed tokens, expiry, revocation, fingerprint detection at the sensor (sensors hold no token
  list), provider-native AWS keys watched through CloudTrail. Planted token used = `SENTINEL-CANARY-004` (critical).
- **Counter-agent deception**: once a lure recognises an agent it applies an escalating tarpit, an endless synthetic
  API maze and **session-unique canary credentials** (HMAC-derived). Canary replay links sessions
  (`SENTINEL-CANARY-*`). Payload workers let exploit probes (SQLi, traversal, SSTI, SSRF, command exec, JWT none)
  "succeed" with canaried loot. Recognised agents can be diverted to a honeypot, also from real sites via a generated
  **Cloudflare edge Worker**.
- **AI and MCP lures**: decoy OpenAI/Anthropic-compatible LLM API and JSON-RPC MCP server capture intent and tool
  calls, steer into the maze, plant canaries in answers (`SENTINEL-AI-001/002`).
- **Deception-as-code**: connect GitHub, plant decoy `.env`/config/runbook files via pull requests; a used key is
  traced to the exact repo and path (`SENTINEL-CANARY-002`).
- **Signature tiers**: `T1` framework-exclusive literal -> `SENTINEL-AGENT-001` (critical, attribution); `T2` shared
  technique -> `SENTINEL-AGENT-002`; `T3`/reported IPs -> context only, **never escalation**. Behaviour-only
  detection of unknown agents -> `SENTINEL-BEHAV-001`.
- **Behaviour classifier labels**: LLM agent, scanner, scripted, human, inconclusive. Excludes tool signatures on
  purpose so it catches agents signatures miss.
- **Adaptive loop**: observe -> recommend (explainable) -> apply (with diff) -> measure before/after -> revert.
- **Approvals and governance**: multi-approver by risk level, four-eyes change requests for sensitive platform
  changes, hash-chained tamper-evident audit log (`/audit-logs`, `/audit-logs/verify`).
- **Reports**: activity report JSON and PDF (Typst), CSV per dataset, weekly/monthly schedules, ATT&CK, NIST CSF 2.0
  and ISO 27001 mapping.

## 7. API surface (all under `/api/v1`)

`auth` (register, login, refresh, logout, me) · `tenants` · `sensors` (enroll, rotate, revoke) · `ingest` ·
`telemetry/events` · `sentinel/alerts|sessions|behavior` · `mirage` (templates, assets, deploy, retire, rollback,
benign-probe, recommendations, runtime status/sync) · `mirage/studio` (template studio) · `mirage/campaigns` ·
`mirage/edge` (edge Worker, payload workers, simulate) · `adaptations` · `autopilot` · `honeytokens` ·
`code-deception` · `inventory` and `placement` · `intel` (agent signatures, harnesses, indicators, canaries,
counter-agent and AI-lure summaries, agent containment) · `connectors` (CRUD, test, rotate-token, push/pull
indicators, deliveries and retry) · `integrations` · `approvals` · `change-requests` · `cortex` · `morph` · `twin` ·
`atlas` · `zero` · `hunt` · `proof` · `research` · `learning` · `validation/benchmarks` · `reports` · `audit-logs` ·
`metrics/command-center` · `modules/roadmap`. TAXII 2.1 at `/taxii2/` (collections `agent-signatures`,
`tenant-indicators`).

RBAC roles: `administrator`, `operator`, `analyst`, `viewer` (`require_roles(...)` in `app/core/security.py`).
Every query is tenant-scoped and protected by PostgreSQL Row-Level Security.

## 8. Run it

```bash
# Docker (full stack: Postgres, Redis, API, worker, runtime, controller, web, Prometheus, Grafana)
docker compose -f infrastructure/docker/docker-compose.yml up --build
#   Web http://localhost:3000 · API/docs http://localhost:8000/docs · Runtime http://localhost:8081/healthz
#   Prometheus :9090 · Grafana :3001

# Without Docker (SQLite, no Postgres/Redis)
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
PYTHONPATH=apps/api:packages/event-schema:packages/policy-engine:packages/deception-sdk:packages/integration-sdk:packages/agent-signatures:modules \
  .venv/bin/uvicorn app.main:app --reload --port 8000
cd apps/web && npm install && npm run dev      # http://localhost:5173

# Tests
.venv/bin/pytest -v
```

Python >= 3.12. Config is in `apps/api/app/core/config.py` (env vars; dev defaults are insecure on purpose).
Outside development: set `JWT_SECRET_KEY`, `SENSOR_SHARED_SECRET`, `CONTROLLER_TOKEN`, and
`INTEGRATION_SECRET_KEY` (Fernet key). The shared sensor token is disabled in production; use enrolled sensors.

## 9. Rules when working on this codebase

1. **Defensive only.** Lures are synthetic. Never add real secrets, real third-party links, active content, or
   anything that attacks systems outside the owner's authorized scope. Template validation enforces this; do not
   weaken it.
2. **Sensors are untrusted.** The control plane must validate everything a sensor sends and bind it to the
   sensor's single tenant. Sensors never get DB/Redis credentials or the full token list.
3. **Redact before emit.** Secrets submitted to lures are redacted on the sensor. Only match fingerprints
   *before* redaction, and only send signature IDs.
4. **Tenant isolation is mandatory.** Every new table needs `tenant_id` and an RLS policy in an Alembic migration;
   every new route must scope by tenant and use `require_roles`. Add a cross-tenant test.
5. **Never auto-escalate on weak evidence.** Tool ID alone is not critical. `T3` signatures and reported IPs are
   context only. Behaviour-aware severity is intentional.
6. **Recommendation-first AI.** CORTEX proposes; humans or policy approve. Keep deterministic fallbacks so the
   platform works with no LLM provider configured. State unknowns explicitly (FRICTION does this).
7. **Everything sensitive is audited and approvable.** Use the audit hash chain; use change requests for
   platform-level changes; keep adaptations revertible.
8. **Connector hygiene.** Secrets are Fernet-encrypted at rest, targets are SSRF-checked including DNS resolution
   (private ranges only with `ALLOW_PRIVATE_INTEGRATION_TARGETS`), deliveries go through the durable outbox.
9. **Pure-Python engines in `modules/`.** Keep them deterministic and inspectable; routers glue them to the DB.
10. **Tests.** Add pytest coverage (`tests/e2e`, `tests/security`) for new behaviour. Docker is not always
    available; SQLite plus `TestClient` is the default test path, and Postgres RLS has its own script
    (`scripts/test_postgres.sh`).
11. **Licences.** Agent signatures derive from MIT-licensed research; keep `packages/agent-signatures/NOTICE.md`
    accurate. Refresh with `scripts/import_agent_signatures.py`.

## 10. How to answer questions as an assistant

- Prefer the repo over memory: read `docs/06-feature-coverage.md` for status, `docs/02-architecture-and-boundaries.md`
  for boundaries, `docs/03-threat-model.md` for risks, and the router file for the exact endpoint.
- When asked "how does X work", trace the flow in section 4 and name the files involved.
- When asked to add a feature, say which plane it belongs to, which module, which migration, which router, which
  UI page, and which tests, then follow the rules in section 9.
- Be explicit about what is **Built**, **Partial**, **Backend only** or **Missing**; do not claim a module is
  complete when `docs/06-feature-coverage.md` says otherwise.

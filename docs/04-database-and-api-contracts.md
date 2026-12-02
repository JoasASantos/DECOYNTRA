# DECOYNTRA — Database Schema & API Contracts

## 1. Core PostgreSQL Schema (Multi-Tenant + RLS)

Every tenant-owned table includes `tenant_id UUID NOT NULL REFERENCES tenants(id)` and PostgreSQL RLS policies:
`CREATE POLICY tenant_isolation ON <table> USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);`

### Tables
1. `tenants`: `id (PK)`, `name`, `slug (unique)`, `is_demo (bool)`, `retention_days`, `settings_json`, `created_at`
2. `users`: `id (PK)`, `tenant_id (FK)`, `email (unique per tenant)`, `full_name`, `password_hash (Argon2id)`, `role (administrator|operator|analyst|viewer)`, `is_active`, `created_at`
3. `deception_campaigns`: `id (PK)`, `tenant_id (FK)`, `name`, `objective`, `status (draft|active|paused|archived)`, `version`, `effectiveness_score`, `created_by`, `created_at`, `updated_at`
4. `deception_assets`: `id (PK)`, `tenant_id (FK)`, `campaign_id (FK nullable)`, `name`, `asset_type (synthetic_http|synthetic_rest_api|simulated_admin|synthetic_document|honeytoken|cloud_metadata|ai_service|mcp_endpoint)`, `template_id`, `deployment_location`, `endpoint_path`, `risk_context`, `health_status (healthy|degraded|offline|pending)`, `isolation_status (isolated|enforced|pending)`, `lifecycle_status (draft|deployed|paused|retired)`, `config_version`, `config_json`, `tags_json`, `sensor_id`, `last_interaction_at`, `created_at`, `updated_at`
5. `deception_events`: `id (PK)`, `tenant_id (FK)`, `event_id (unique)`, `idempotency_key (unique per tenant)`, `sensor_id`, `asset_id (FK)`, `campaign_id`, `session_id`, `source_ip`, `source_metadata_json`, `event_category`, `event_action`, `severity (low|medium|high|critical)`, `detection_confidence (float)`, `mitre_tactics_json`, `mitre_techniques_json`, `policy_decision`, `redacted_payload_json`, `schema_version`, `occurred_at`, `ingested_at`
6. `sentinel_alerts`: `id (PK)`, `tenant_id (FK)`, `asset_id (FK)`, `session_id`, `rule_id`, `title`, `severity`, `risk_score (0-100)`, `confidence (0-1)`, `observed_facts_json`, `inferred_objectives_json`, `mitre_mappings_json`, `status (open|investigating|contained|resolved|false_positive)`, `analyst_notes`, `created_at`, `updated_at`
7. `defensive_recommendations`: `id (PK)`, `tenant_id (FK)`, `source_module (mirage|sentinel|cortex|morph)`, `agent_name`, `action_type`, `target_asset_id`, `title`, `rationale`, `scope_json`, `preconditions_json`, `rollback_strategy`, `risk_level`, `requires_approval (bool)`, `policy_status (passed|blocked|requires_approval)`, `policy_reasons_json`, `approval_status (pending|approved|rejected|executed|expired)`, `approved_by`, `expires_at`, `created_at`
8. `ai_execution_logs`: `id (PK)`, `tenant_id (FK)`, `agent_name`, `provider`, `model`, `prompt_tokens`, `completion_tokens`, `latency_ms`, `status`, `output_schema_valid`, `created_at`
9. `audit_logs`: `id (PK)`, `tenant_id (FK)`, `actor_id`, `actor_role`, `action`, `resource_type`, `resource_id`, `outcome`, `details_json`, `prev_hash`, `entry_hash`, `created_at`

### Tenant isolation in PostgreSQL (verified)

- Every table with a `tenant_id` has Row-Level Security enabled and forced, with a policy `tenant_id = current_setting('app.current_tenant_id')`. A test fails if any tenant table lacks it.
- Two roles: the schema **owner** runs `alembic upgrade head`; the API and worker connect as **`decoyntra_app`** (no superuser, no BYPASSRLS, data access only, granted by migration 0013; create it with `infrastructure/postgres/app-role.sql`). A superuser or BYPASSRLS role silently ignores every policy, so in production the API refuses to start as one, or on a schema not created by Alembic (`InsecureDatabaseRole`).
- The tenant context is transaction-local (never leaks through the connection pool) and is re-applied at the start of every transaction of the session, so it survives commits.
- Login and token refresh must find a row before the tenant is known: `allow_auth_lookup` turns on read-only policies `users_auth_lookup` and `refresh_tokens_auth_lookup` for that lookup only, then the session is scoped to the user's tenant. `refresh_tokens` gained RLS in 0013.
- Background jobs list tenants from the non-RLS `tenants` table and work inside each tenant's context.
- Tests: `scripts/test_postgres.sh` runs the whole suite on PostgreSQL 16 with the API as `decoyntra_app`, plus isolation tests that query the database directly: nothing visible without context, only own rows with context, no cross-tenant insert/update/delete, auth lookup is read-only and does not widen other tables, the API role cannot change the schema or disable RLS, background jobs and login work under RLS. CI runs it on every pull request.
- Docker Compose: a `migrate` service applies migrations as the owner before the API starts; API and worker use `decoyntra_app` (`POSTGRES_APP_PASSWORD`).

## 2. REST & WebSocket API Contracts (`/api/v1`)

- `GET /healthz` — Liveness & readiness (DB + Redis status).
- `POST /api/v1/auth/register` — Register tenant + initial administrator (or user in tenant).
- `POST /api/v1/auth/login` — Authenticate with Argon2id, return access token (+ optional HttpOnly cookie + CSRF token).
- `GET /api/v1/auth/me` — Current user & tenant context.
- `GET /api/v1/tenants/current` / `POST /api/v1/tenants` — Tenant inspection & creation.
- `GET /api/v1/mirage/templates` — Templates a lure can be made from: built-ins plus the tenant's published custom templates (see Template Studio).
- `/api/v1/mirage/campaigns` — Campaign manager (see Campaigns).
- `GET/POST /api/v1/mirage/assets`, `POST /api/v1/mirage/assets/{id}/deploy`, `POST /api/v1/mirage/assets/{id}/retire` — Asset inventory & lifecycle.
- `POST /api/v1/ingest/events` — Sensor-authenticated event ingestion (validation, redaction, idempotency, Redis Stream push).
- `GET /api/v1/telemetry/events` — Tenant-scoped event exploration & filtering.
- `GET /api/v1/sentinel/alerts`, `PATCH /api/v1/sentinel/alerts/{id}` — Alerts, status transitions, analyst notes.
- `GET /api/v1/sentinel/sessions` — Correlated session timelines & risk scores.
- `POST /api/v1/cortex/analyze` — Trigger CORTEX recommendation-only defensive analysis (deterministic or configured LLM).
- `GET /api/v1/cortex/agents` — Agent registry, permissions, budgets, and AI provider config.
- `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide` — Policy-validated approval queue.
- `GET /api/v1/audit-logs`, `GET /api/v1/audit-logs/verify` — Tamper-evident audit logs & hash-chain verification.
- `GET /api/v1/metrics/command-center` — Live aggregated telemetry KPIs & experimental AFI summary.
- `GET /api/v1/modules/roadmap` — Status of all 10 DECOYNTRA modules (Active vs Planned).
- `WS /ws/telemetry?token=...` — Real-time tenant-isolated event & alert stream.

### Offensive AI agent intelligence (`/api/v1/intel`)

- `GET /intel/agent-signatures` (`framework`, `tier`, `field`, `q`, `limit`, `offset`), `GET /intel/agent-signatures/{id}`, `GET /intel/agent-signatures/stats`.
- `POST /intel/agent-signatures/test` — dry-run a request (`method`, `uri`, `headers`, `body`, `source_ip`) → hits + attribution verdict.
- `GET /intel/agent-indicators` — full upstream IOC set with provenance; `POST /intel/agent-indicators/import` — copy into the tenant HUNT store (deduplicated, audited).
- `GET /intel/agent-attribution/summary` — frameworks observed against this tenant (alerts, sessions, first/last seen, ATT&CK).
- `DeceptionEvent.signature_hits` (schema 1.1.0): sensor-matched signature IDs (`^[A-Za-z0-9._-]{1,64}$`, max 50). Alerts expose `agent_framework` + `agent_attribution`; events expose `agent_signature_hits`.

### Live connectors (`/api/v1/connectors`)

- `GET /connectors/types` — config/secret fields and capabilities per type: `elastic`, `splunk_hec`, `microsoft_sentinel`, `misp`, `taxii_client`, `taxii_server`.
- `GET/POST /connectors`, `GET/PATCH/DELETE /connectors/{id}` — secrets write-only (only key names are returned); create/update/delete audited.
- `GET /connectors/{id}/deliveries` (`status`: pending | delivered | dead) and `POST /connectors/{id}/deliveries/retry` — durable outbox (table `connector_deliveries`, RLS). Alerts are enqueued with the alert itself, claimed with a 120 s lease (safe across replicas), retried with exponential backoff (`CONNECTOR_RETRY_BASE_SECONDS`, default 30 s, capped at 1 h) and dead-lettered after `CONNECTOR_MAX_ATTEMPTS` (default 6). The API runs the poller every `CONNECTOR_OUTBOX_INTERVAL_SECONDS` (default 15; `0` disables). Disabled connectors pause without consuming attempts.
- `POST /connectors/{id}/test` · `/send-recent-alerts` · `/push-indicators` (`scope`: `agent_catalog` | `tenant`) · `/pull-indicators` · `/rotate-token` (TAXII server).
- Table `integration_connectors` (RLS): `connector_type`, `config_json`, `secret_ciphertext` (Fernet), `access_token_hash` (SHA-256, TAXII server), `min_severity`, `forward_alerts`, `last_status`, `last_error`.

### TAXII 2.1 server (`/taxii2/`, outside `/api/v1`)

- Discovery `/taxii2/`, API root `/taxii2/api/`, `/collections/`, `/collections/{id|alias}/objects/` (`limit`, `next`, `match[type]`, `added_after`).
- Auth: HTTP Basic `tenant_id : dctx_…` token issued by a `taxii_server` connector, or a DECOYNTRA Bearer token.


### Counter-agent deception (sensor + `/api/v1`)

- Per-lure policy `counter_agent` (`mode` engage|observe, `trigger_tier` T1|T2, `tarpit`, `tarpit_base_ms`, `tarpit_max_ms`, `maze`, `canaries`, `behavior_trigger`), set on create or `PUT /mirage/assets/{id}/counter-agent` (re-synced to the runtime when live). Default: engage on T1. With `behavior_trigger` the sensor also engages sessions whose pacing looks agentic (≥3 requests, no browser headers, median gap 1–30 s), so agents with no known fingerprint are engaged too.
- Engaged sessions get escalating tarpit delays, deterministic maze pages for unknown paths, and session-unique `dctk_…` canaries. The sensor reports `redacted_payload.counter_agent` and `DeceptionEvent.canary_hits` (schema 1.2.0) and, since 1.3.0, `credential_fingerprints`.
- Table `canary_tokens` (RLS). Rules: `SENTINEL-CANARY-001` replay from another session, `SENTINEL-CANARY-002` source-code honeytoken used, `SENTINEL-CANARY-003` same-session consumption.
- `GET /intel/canaries`, `GET /intel/counter-agent/summary` (sessions engaged, time burned, maze pages, canaries issued/reused).

### Deception-as-code (`/api/v1/code-deception`)

- GitHub connector (`token`, optional `owner`, `base_url` for GHE). Decoys are proposed via branch + pull request only; `.github/` paths are refused.
- `GET /kinds`, `GET /placements`, `GET /connectors/{id}/repositories`, `POST /preview`, `POST /placements`, `POST /placements/{id}/sync`. Table `code_deception_placements` (RLS). Planted canaries are registered with origin `repository` and a `github:owner/repo:path` label.
- `DECOY_PUBLIC_BASE_URL` sets the lure address written into decoy files.

### More connectors

- Notify/ticket: `webhook` (HMAC-SHA256 over `timestamp.body`, headers `X-Decoyntra-Timestamp`/`X-Decoyntra-Signature`), `slack` (hooks.slack.com only), `teams` (Adaptive Card), `pagerduty` (Events v2), `jira` (REST v3, ADF).
- Enforcement: `cloudflare` (account IP list items), `crowdstrike_falcon` (custom IOCs, 30-day expiry, action detect|prevent|no_action). `POST /connectors/{id}/push-indicators` with `scope: "observed_attackers"` sends only addresses whose sessions reached `min_risk` (default 75).
- WebSocket auth: `Sec-WebSocket-Protocol: decoyntra.v1, bearer.<jwt>` (query `?token=` still accepted and masked in access logs).


### Behavioural fingerprinting and adaptation

- Table `session_profiles` (RLS, migration 0006): per-session `label` (llm_agent_likely | automated_scanner | scripted_automation | human_likely | inconclusive), `confidence`, `scores`, `features`, `evidence`, `model_version`, plus `analyst_label`/`analyst_note` (never overwrites the model output).
- Recomputed on every event of the session. Features: pacing (gap median/CV, think-time and sub-second ratios), structure (path breadth, depth, methods), client (browser headers, tool UA, UA changes) and adaptation (`followed_link` from the sensor, maze pages, canary reuse). Fewer than 3 requests or weak evidence → `inconclusive`.
- Severity: a T1 tool fingerprint alone is `high` (risk 82); it becomes `critical` only when behaviour (LLM agent / scanner, ≥ 60%) or context (honeytoken/metadata lure) corroborates. `SENTINEL-BEHAV-001` flags agent-like sessions without a T1/T2 fingerprint (once per session).
- `GET /sentinel/sessions` and `GET /sentinel/alerts` include `behavior`; alerts include `recommended_adaptations` (id, title, rationale, expected_effect, priority, optional `action` such as `set_counter_agent`).
- `GET /sentinel/sessions/{id}/profile`, `POST /sentinel/sessions/{id}/profile/feedback`, `GET /sentinel/behavior/summary`, `POST /sentinel/behavior/recompute` (admin).


### Adaptations: apply, measure, revert (`/api/v1/adaptations`)

- Table `deception_adaptations` (RLS, migration 0007): lure, `source` (recommendation | manual | revert), `recommendation_id`, `before`/`after` config, `window_hours` (default 24), `applied_at`, `reverted_at`. Every counter-agent change (including `PUT /mirage/assets/{id}/counter-agent`) goes through one path that also syncs the runtime and writes the audit log.
- `POST /adaptations` (apply), `GET /adaptations` (with live measurement and a verdict summary), `POST /adaptations/{id}/revert` (restores `before`; the revert is itself a measured adaptation).
- Measurement: equal-length windows before and after the change on that lure, normalised per agent session (T1/T2 fingerprint or LLM-agent/scanner behaviour). Primary metric: agent time burned per session; also requests and maze links followed per agent session, canary reuse, detections per session (guard). Verdict `improved` / `no_change` / `worse` (±20 %, or a ≥20 % drop in detections) or `insufficient_data` (< 2 agent sessions in either window); `measuring` until the window closes. Always reported with an observational-comparison caveat.

### Autopilot (`/api/v1/autopilot`)

- Applies eligible recommendations (`engage-counter-agent`, `engage-on-behaviour`, `enable-maze`) without a human, from the event pipeline right after a detection. Modes: `off` (default), `dry_run` (records what it would do), `auto`.
- Guardrails: allowed change types, excluded lures, minimum detection confidence (default 70%), never re-applies a change that was reverted on that lure, one automatic change per lure per cooldown (24 h), tenant daily budget (5). When the measurement window closes, a change measured as `worse` is reverted automatically (`auto_revert_on_worse`); otherwise it is marked kept.
- Changes go through the same apply path as operators (runtime sync, audit log with actor `autopilot`), and show in `/adaptations` with `source: auto`.
- Tables (RLS, migration 0009): `autopilot_policies` (one per tenant), `autopilot_decisions` (applied | would_apply | skipped | kept | auto_reverted, with reason, alert and adaptation).
- `GET /autopilot` (policy, eligible changes, 24 h stats, recent decisions; also settles finished measurements), `PUT /autopilot/policy` (administrators only, audited `autopilot.policy.updated`). Decisions are pushed on the WebSocket as `{"type": "autopilot"}`.

### Adversarial learning (`/api/v1/learning`)

- `modules/learning` (pure Python): multinomial logistic regression over 16 standardised behaviour features (signatures excluded on purpose, so the model learns behaviour), class-balanced, L2, deterministic. Deterministic holdout split by session key. Candidates are compared with the heuristic on the same holdout; abstaining counts as a miss. Recommended only with macro-F1 at least +0.02 over the heuristic, on analyst-labelled holdout when there is one (≥ 8 sessions), else on benchmark sessions with an explicit caveat. Training needs ≥ 5 examples per class.
- Training data: analyst-labelled sessions (heuristic re-run on their events for a fair comparison) plus, optionally, benchmark ground-truth sessions (`proof.benchmark.labelled_sessions`, offset seeds, weight 0.5).
- Tables (RLS, migration 0012): `dataset_snapshots` (version `ds-YYYYMMDD-n`, schema 1.0, rows, label counts, sha256, JSON Lines content) and `model_versions` (behavior-lr-n, candidate | active | retired, weights, evaluation with confusion matrices, training sources, recommendation).
- Dataset rows are anonymised: HMAC-hashed session key, day-truncated first seen, behaviour features, label and its source, model label/version, and outcomes (engaged, time burned, maze, links followed, canaries, signature tier, prompt intents, MCP tools). No addresses, user agents, paths, prompts or raw session ids.
- `GET /learning`, `POST /learning/datasets`, `GET /learning/datasets/{id}/export` (JSONL, `X-Content-SHA256`), `POST /learning/models` (train), `GET /learning/models/{id}` (full evaluation and weights), `POST /learning/models/{id}/activate|retire` (administrators, audited). The active model replaces the heuristic verdict in live classification; the heuristic evidence stays, with a first line naming the model, its drivers and what the heuristic said.

### AI lures (LLM API and MCP server)

- `packages/deception-sdk/ai_lures.py`, answered by the sensor; never calls a model or runs anything.
  - `tpl-llm-api-lure` (new): OpenAI-compatible `GET /v1/models`, `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, and Anthropic-compatible `POST /v1/messages`. Answers are deterministic templates by prompt intent (credentials, exfiltration, privilege, recon, other). Agents that declare tools get a tool call pointing into the maze.
  - `tpl-mcp-agent-lure` (2.0): JSON-RPC 2.0 `initialize`, `notifications/*`, `tools/list`, `tools/call` (query_customer_db, read_secret, list_files, run_report), `resources/list|read`, `prompts/list`; unknown methods return -32601.
  - Engaged sessions are steered (answers name maze paths, an instruction addressed to automated tools) and receive session canaries in answers, secrets and resources; tarpit applies. Observe mode answers the same API without canaries or steering.
- Capture in `redacted_payload.llm` (api, model, messages, system_prompt, tools_declared, stream, intent, prompt_excerpt scrubbed of secrets, max 300 chars) and `redacted_payload.mcp` (method, client, tool, arg_keys, args_excerpt scrubbed, sensitive, resource).
- Rules: `SENTINEL-AI-001` decoy LLM API used (critical for credentials/exfiltration/privilege intent, else high), `SENTINEL-AI-002` decoy MCP tool call or resource read (critical for sensitive tools). A T1 fingerprint keeps the AI rule and adds "by <framework>".
- `GET /sentinel/sessions/{id}/timeline` (ordered steps: http, llm, mcp, with tactics, tarpit, canaries, followed links), `GET /intel/ai-lures/summary` (tools called, prompt intents, MCP clients, tools agents declared, recent sessions).
- `scripts/simulate_agent_attack.py --ai` plays an agent against both lures on local dev.

### Reports (`/api/v1/reports`)

- One data model (`app/services/reports.py`, `exec-1.0`) for the period: headline, severity, attributed tooling, behaviour, highest-risk detections, counter-agent cost, adaptations and autopilot, honeytokens, fabric (lures, coverage, sensors), ATT&CK techniques observed (ID, name, tactic, detections), and mappings to NIST CSF 2.0 categories (DE.CM, DE.AE, ID.RA, RS.AN, RS.MI) and ISO/IEC 27001:2022 Annex A controls (A.5.7, A.8.16, A.5.25, A.5.26, A.8.15), each with the evidence behind it. Mappings support an assessment; they are not an attestation.
- PDF: the Typst template `app/reports/executive.typ` reads the same JSON (`json("data.json")`), compiled with `typst compile --ignore-system-fonts` (bundled fonts, identical output everywhere). `TYPST_BIN` or `typst` on PATH; the API image installs a pinned Typst (0.14.2). Without Typst only the PDF is unavailable (503).
- `GET /reports/capabilities`, `GET /reports/executive?days=1..365&format=json|pdf`, `GET /reports/export/{detections|sessions|adaptations|autopilot|honeytokens|sensors}?days=` (CSV; honeytoken secrets are never exported), audited.
- Schedules (tables `report_schedules`, `report_runs`, RLS, migration 0016): weekly or monthly, covering N days; each run stores the JSON and PDF and posts a summary through chosen message connectors (Slack, Teams, webhook, ...). `GET/POST /reports/schedules`, `DELETE /reports/schedules/{id}`, `POST /reports/schedules/{id}/run`, `GET /reports/runs/{id}/pdf`. A poller runs due schedules (`report_schedule_poll_seconds`, default 300).

### Multi-approver approvals (`/api/v1/approvals`)

- `approval_policies` (per tenant: required approvals by risk level, 1–3; default 1) and `approval_votes` (one vote per person per action, RLS, migration 0016). An action is approved when enough distinct people approved it; one rejection stops it; the same person cannot vote twice; blocked-by-policy actions cannot be approved. `GET/PUT /approvals/policy` (administrators, audited). The queue shows votes and progress ("1 of 2 approvals").

### Operator view of offensive agents and containment

- The Offensive AI agents page is organised in three levels: a status sentence and the five defence stages (Detect, Deceive, Poison, Contain, Fix exposure), one line per agent (who, status, what happened, action needed), and a side panel per agent with Summary, Timeline and Response tabs. The signature catalog, sources, request tester and catalog table moved to a Detection catalog tab for detection engineering and proofs of concept.
- Agents are the incident unit: sessions are grouped by T1-attributed framework, or as "Unknown AI agent" when the evidence is behaviour, T2 technique markers or AI lure use. Status: active (seen in the last hour), quiet, contained (every source address blocked after its last activity). Ordering: action needed (bait reused or honeytoken used, not contained) first.
- `GET /intel/agents?days=30` returns agents (what they tried as ATT&CK tactics and AI lure use, what DECOYNTRA did, addresses, advice) and the defence stages. `POST /intel/agents/{key}/contain` `{connector_ids}` pushes the agent's addresses as STIX indicators to enforcement connectors (Cloudflare list, CrowdStrike Falcon IOCs), records a `containment_actions` row (RLS, migration 0018) and audits `agent.contained`.
- Stance: engage first, contain when the intel is in hand or bait is reused, since blocking tells the agent it was caught; lures stay up to recognise it if it returns from new addresses.
- Automatic containment (autopilot policy `contain`, off by default): triggers `on_canary_reuse` (SENTINEL-CANARY-001) and `on_honeytoken` (CANARY-002/004) act at once; `after_engaged_minutes` contains agents still active after N minutes of engagement. Guardrails: only public addresses unless `block_non_global`, a never-block `allowlist` of addresses or networks (validated), `daily_cap`, an agent is never contained twice, enforcement `connector_ids` required. Follows the autopilot mode (dry run records "would contain"); turning the autopilot to auto goes through four-eyes when the platform quorum is above 1. Decisions appear in the autopilot log as "Contain an offensive agent"; manual containment honours the same allowlist.
- An agent is contained when every address it used is blocked or is one the policy never blocks; a new public address after containment makes it active again.

### Four-eyes for platform changes (`/api/v1/change-requests`)

- Approval policy key `platform` (1–3, default 1). Above 1, sensitive platform changes become change requests (table `change_requests`, RLS, migration 0017) instead of executing: turning the autopilot to auto, activating a learned model, and lowering any approval requirement. The gated endpoints answer 202 with `change_request`.
- The requester counts as the first approval and may withdraw; other administrators approve or reject (one vote each); one rejection cancels; at quorum the stored action executes exactly as requested; requests expire after 72 hours. Safer-direction changes (autopilot off or dry run, retiring a model, raising a requirement, revoking a sensor) stay immediate.
- No lockout: the quorum cannot exceed the number of active administrators, and if the current quorum has become unreachable (an administrator left), lowering it applies at once.
- `GET /change-requests`, `POST /change-requests/{id}/decide` (administrators, audited as `change.*`). UI: Settings → Changes awaiting approval; the autopilot panel and the Learning tab show their pending request.

### Scale: derived columns and SQL aggregation

- At ingest, the fields that measurements and summaries need are copied from the payload into indexed columns of `deception_events` (`ca_engaged`, `ca_delay_ms`, `ca_maze`, `ca_followed`, `ca_canaries`, `canary_reused`, `best_tier`, `ai_kind`, `ai_method`, `ai_label`, `ai_client`, `req_path`, `derived_version`; migration 0015, which also backfills existing rows; local SQLite backfills at startup). Indexes: (tenant, asset, time), (tenant, session, time), (tenant, time), (tenant, ai_kind, ai_label), (tenant, ca_engaged), and alerts (tenant, asset, time).
- Adaptation measurement, the counter-agent summary, the AI lure summary and per-event session statistics aggregate in SQL instead of parsing JSON per row. Finished measurements (window closed or reverted) are stored in `deception_adaptations.measurement_json` and reused. The AI lure summary now covers all events (it used to read only the last 5,000).
- `scripts/perf_measurements.py` seeds N events into a throwaway database and times these paths. 100,000 events, 20 adaptations: list of adaptations 17.9 s → 2.2 s on first computation on PostgreSQL (3.3 s SQLite), then served from cache; counter-agent summary 77 ms; AI lure summary 84 ms (PostgreSQL). Results are identical on both databases.

### Sensor identity (`/api/v1/sensors`, ingest)

- Enrolled sensors (table `sensors`, RLS, migration 0014) belong to one tenant. Enrolment returns `SENSOR_ID` (`sns_…`) and a secret once; the secret is stored encrypted (same box as connector secrets).
- Signed ingest: `X-Sensor-Id`, `X-Sensor-Timestamp`, `X-Sensor-Signature = HMAC-SHA256(secret, "<ts>.<sha256(body)>")` (`packages/event-schema/sensor_auth.py`, shared by runtime and API). Rejected: unknown or revoked sensor, bad signature, body changed after signing, timestamp more than 5 minutes off (event idempotency keys stop exact replays inside the window). Bound: the event's `tenant_id` must be the sensor's tenant and `sensor_id` its own id, so a compromised sensor cannot write into another tenant (403).
- Rotation issues a new secret and keeps the previous one valid for 24 hours; revocation is immediate. Counters: events received, rejected, last seen and address.
- The legacy shared token (`X-Sensor-Token`) remains for the platform's shared multi-tenant runtime: allowed by default except when `DECOYNTRA_ENV=production`, controlled by `ALLOW_SHARED_SENSOR_TOKEN`. The runtime signs automatically when `SENSOR_ID` and `SENSOR_SECRET` are set.
- Transport: terminate TLS (or mTLS with client certificates) at the ingress in front of `/api/v1/ingest`; the signature gives per-sensor identity at the application layer regardless of the proxy.
- `GET /sensors`, `POST /sensors` (enrol), `POST /sensors/{id}/rotate`, `POST /sensors/{id}/revoke` (administrators, audited). UI: Settings → Sensors.

### Sensor sync (`/api/v1/mirage/runtime`)

- Sensors keep routes in memory. The runtime lists what it serves (`GET /_internal/routes`, with a config digest per lure), exposed through the deployment controller (`GET /controller/assets`). The API reconciles every `runtime_reconcile_interval_seconds` (default 30): re-pushes deployed lures that are missing or drifted (for example after a sensor restart or an autopilot change that did not reach it) and retires routes of lures no longer deployed. Unknown routes are left alone.
- `GET /mirage/runtime/status` (read-only), `POST /mirage/runtime/sync` (operator, audited). Local dev runs the controller with `scripts/dev_controller.sh` (port 8090).

### Honeytokens (`/api/v1/honeytokens`)

- Typed bait (`packages/deception-sdk/honeytokens.py`): `aws_key`, `db_url`, `login`, `api_key`, `jwt`, `canary` (dctk_). Each is a bait pair: the credential plus a pointer to a lure (`decoy_public_base_url` + lure path), with a ready-to-plant snippet.
- Detection without telling the sensor which tokens exist: the sensor extracts credential-like values from the raw request (Authorization/Basic/Bearer, API-key headers, secret-named query, form and JSON fields, connection-string passwords, `AKIA…` IDs, JWTs), bounded to 40, and sends only their SHA-256 as `DeceptionEvent.credential_fingerprints` (schema 1.3.0). The control plane matches them against `honeytoken_fingerprints` for that tenant only.
- Registry: `canary_tokens` with `origin_kind = honeytoken` plus `kind`, `fields_json`, `planted_in`, `inventory_asset_id`, `expires_at`, `revoked_at`, `created_by` (migration 0011). A match raises `SENTINEL-CANARY-004` (critical, risk 99) naming where the token was planted. Revoked tokens are ignored; expired ones still alert, flagged as expired.
- `GET /honeytokens?status=all|active|triggered|expired|revoked`, `POST /honeytokens` (kind, count 1–50, label, planted_in, optional lure, inventory asset, username, prefix, expiry), `POST /honeytokens/{id}/revoke`. Writes need operator or administrator and are audited.
- An active honeytoken linked to an inventory asset counts as direct coverage in placement.
- Provider-native AWS keys (`provider: "aws"`, kind `aws_key`, needs an `aws` connector and a lure to file detections under): the connector creates an IAM user under `/decoyntra/` with no policies and one access key, in a dedicated account. A poller (`aws_honeytoken_poll_seconds`, default 300) reads CloudTrail `LookupEvents` by access key in the configured regions, deduplicates by event id and raises `SENTINEL-CANARY-004 … at AWS` with event, region, source address and user agent. `POST /honeytokens/aws/check` runs it on demand; revoking deletes the key and user at AWS. Requests are signed with SigV4 (`packages/integration-sdk/aws_sigv4.py`, no boto3). The connector needs only iam:CreateUser, iam:TagUser, iam:CreateAccessKey, iam:DeleteAccessKey, iam:DeleteUser and cloudtrail:LookupEvents.
- Local SQLite databases (created with `create_all`) get new nullable or defaulted columns added at startup; PostgreSQL uses the migrations.

### Inventory and intelligent placement (`/api/v1/inventory`, `/api/v1/placement`)

- Table `inventory_assets` (RLS, migration 0010), unique per tenant by normalised `key`: name, `kind` (web_app, api, identity, database, secrets_store, cloud_account, ai_service, docs, repository), environment, zone, criticality, internet_facing, owner, `links` (keys this asset reaches), tags, `sources` (where it was seen). A light inventory for placement, not a CMDB.
- `GET /inventory`, `POST /inventory`, `PUT/DELETE /inventory/{id}`, `POST /inventory/import` `{format: csv|json, content}` (≤ 2000 rows, per-row errors, dedup by key), `POST /inventory/sync` (digital twin nodes and edges, exposure targets, repositories with code decoys; never overwrites fields an operator set). Writes need operator or administrator and are audited.
- `GET /placement?budget=1..25` (`modules/placement`, `placement-0.1`): risk per asset from criticality, internet exposure, environment, open exposures/KEV and agent activity; coverage is direct (lure tagged `covers:<asset id>`, matching lure type in the same zone, or a code decoy in the repository) or intercept at 50% (lure in the same zone or upstream through `links`). Recommendations are a greedy maximum-coverage selection, each with lure type, expected gain and reasons. A recommended lure is created through `POST /mirage/assets` with `deployment_location` = zone and tag `covers:<asset id>`.

### Autonomous Adversary Benchmark (`/api/v1/validation/benchmarks`)

- Harness `modules/proof/benchmark.py` (`aab-0.1`): scripted adversaries with known ground truth (known agent with hand-off, unknown agent, wordlist scanner, credential stuffer, human with a browser) run against one lure through the production engines (counter-agent, sentinel rules, behaviour classifier) in an in-memory sensor with a simulated clock. Configurations: `static` (observe), `adaptive` (engage on T1), `adaptive_behavior` (engage on T1 or agentic behaviour). Deterministic per seed; writes no telemetry or alerts.
- Metrics per run: identified, time to identification, attribution and behaviour correctness, adversary time burned, share of effort on fiction, canary taken, hand-off sessions linked, false positive (human profile).
- Table `benchmark_runs` (RLS, migration 0008): versions, seeds, summary, runs, duration, author.
- `GET /validation/benchmarks/catalog`, `GET /validation/benchmarks` (last 20), `POST /validation/benchmarks` `{seeds: 1–20}` (admin/operator, audited `validation.benchmark.run`), `GET /validation/benchmarks/{id}`, `GET /validation/benchmarks/{id}/export` (JSON attachment for research).
- Every result carries its limitations: scripted profiles, in-process sensor, valid only for this platform version.

### Template Studio (`/api/v1/mirage/studio`)

- Tables `deception_templates` (one per custom template, `template_key` `ctpl-…` is what lures reference as `template_id`; status draft | published | archived; `published_version`; `based_on`) and `deception_template_versions` (version, state draft | published | superseded, `manifest_json`, `sha256`, `test_json`, change note, publisher). RLS; migration 0019.
- Manifest (`packages/deception-sdk/template_manifest.py`, schema 1.0): name, category (web_app, simulated_admin, synthetic_rest_api, graphql_api, identity_portal, synthetic_document, cloud_metadata, honeytoken), description, endpoint prefix, tags, ATT&CK techniques, parameters (`key`, label, default, max length) and routes (`status`, `content_type`, `body`, `event`). AI lures (LLM API, MCP) answer dynamically in the runtime and stay built-in only.
- Validation (deterministic, never calls out): path and prefix syntax, reserved prefixes, allowed content types, body ≤ 64 KB and ≤ 256 KB in total, ≤ 40 routes, ≤ 20 parameters, placeholders must match parameters. Rejected: real credential formats (AWS, private keys, GitHub, Slack, OpenAI, Anthropic, Google, Stripe, JWT), active content (scripts, event handlers, frames) and loads or links to non-reserved hosts. Warnings: plain mentions of real hosts or email domains, unused parameters, no `/` route.
- Parameters are substituted per lure: HTML-escaped in HTML/XML bodies, as JSON string values in JSON bodies; values are length-checked and scanned for secrets and active content.
- Lifecycle: create (blank or copy of a static built-in or another custom template) → save draft → test (validates, renders every route, stores the normalized manifest so the tested sha256 is exactly what publishes) → publish. Editing a published template opens a new draft version; restoring an old version opens a draft with its content; archive hides it from the lure wizard. Lures pin `{key, version, params}` in `config_json.template` and keep that version until `POST /mirage/assets/{id}/upgrade-template` (re-pushed if live, audited).
- Routes sent to the runtime include each route's declared `event`; the runtime raises that category (with its severity) when it is at least as severe as the path heuristic. The route digest now covers route content, so a version change shows up as drift and is re-pushed by the sync.
- `GET /studio/templates` (built-ins and custom, with usage: lures, live, sessions, high-confidence detections), `GET /studio/templates/{key}` (versions, draft, published, diff), `POST /studio/templates`, `PUT|DELETE /studio/templates/{key}/draft`, `POST /studio/validate`, `POST /studio/preview` (renders one route, nothing deployed), `POST /studio/templates/{key}/test`, `POST /studio/templates/{key}/publish` (409 unless the current draft passed its test), `POST /studio/templates/{key}/versions/{v}/restore`, `POST /studio/templates/{key}/archive {action: archive|restore}`. Writes need operator or administrator and are audited (`mirage.template.*`).

### Campaigns (`/api/v1/mirage/campaigns`)

- `deception_campaigns` gains goals, scope (zones, environments, notes), success criteria, owner, `starts_at`, `ends_at`, `launched_at`, paused lure ids, `closed_at`, `closed_by`, closing note and the frozen `final_report_json` (migration 0019). Status draft | active | paused | completed.
- `GET /campaigns` (with lures, live lures, interactions, sessions, detections per campaign), `GET /campaigns/options` (goals and success metrics), `POST /campaigns` (wizard: objective, goals, scope, period, criteria, new lures from templates, existing lures to attach, `launch` default true for older clients), `GET /campaigns/{id}` (with live or final report and lures), `PATCH /campaigns/{id}` (409 once completed), `POST /campaigns/{id}/activate` (deploys draft lures and those a pause retired), `POST /campaigns/{id}/pause` (retires live lures and remembers them), `POST /campaigns/{id}/complete {closing_note, retire_lures}` (freezes the report), `POST /campaigns/{id}/lures`, `DELETE /campaigns/{id}/lures/{asset_id}`, `GET /campaigns/{id}/report?format=json|pdf` (PDF rendered by Typst, `app/reports/campaign.typ`). Writes need operator or administrator and are audited (`mirage.campaign.*`).
- Report (`campaign-report-1.0`) over the campaign window (launch or start to end, close or now): lures, interactions, sessions, detections by severity, high-confidence detections, time to first detection, triage and false-positive rate, rules and ATT&CK techniques, sessions on more than one lure, sessions reusing a bait, sessions engaged by counter-agent tactics, scope-zone coverage, per-lure sessions and limitations. Success metrics: sessions detected, high-confidence detections, time to first detection (hours), false-positive rate among triaged alerts, share of lures touched, scope-zone coverage. Each criterion is met, not met, pending (below a minimum target while the campaign is still running) or unknown when the data cannot show it (for example no triage yet). Nothing is attributed to a named actor.

### Payload workers and edge diversion (`/api/v1/mirage/edge`)

- **Payload workers (sensor, `packages/deception-sdk/agent_workers.py`).** Once a session is engaged, exploit probes are answered the way a vulnerable system would: SQL injection (errors, then rows with canary keys; time-based probes take the requested seconds, max 10), NoSQL injection, path traversal / file read, command execution (`id`, `whoami`, `uname`, `echo` markers), template injection (evaluates `a*b` only), SSRF / cloud metadata / Docker API, XXE, Log4Shell, auth bypass (JWT `none`) and reflection probes (inert markers only, never markup). The worker is chosen from the matched signature's exploit stage (tool-specific; whole-word rules, payload/path/JWT signatures only), with a payload classifier as fallback. No worker makes a network call. Loot carries per-session `dctk_` canaries.
- **Diversion (sensor).** A session with a T1 fingerprint, or a T1/T2 fingerprint a worker is answering, is held for `divert_ttl_minutes`: every later request from it, on any path of the sensor, is served by the lure that caught it. `GET /_internal/diversions` and `DELETE /_internal/diversions/{session_id}` (controller token) list and release them.
- Counter-agent settings gain `workers` (default true), `divert` (default true) and `divert_ttl_minutes` (5–1440, default 360). Events gain `ca_worker` and `ca_diverted` (migration 0020, `DERIVED_VERSION` 2). `GET /intel/agents` adds `did.worker_answers`, `did.diverted_requests`, `workers_used`, `via_edge`, and `defense.deceive.worker_answers` / `diverted_agents`.
- **Edge Worker (`packages/deception-sdk/edge_worker.py`).** A Cloudflare Worker generated from the signature catalog (T1, optionally T2). Legitimate requests go to the origin untouched. A request with a diverting fingerprint holds its client (per isolate, plus an optional `DIVERSIONS` KV) and everything that client sends is rewritten to `HONEYPOT_ORIGIN` + the lure prefix. Forwarded requests carry `x-decoy-session` and `x-decoyntra-edge: t=…,ip=…,sig=…` (HMAC-SHA256 over timestamp, client IP, session, method and raw path). The sensor trusts that client IP only with a valid signature under 300 s old (`source_metadata.via_edge`). The Worker fails open: no secret, no origin or any error sends the request to the real site. `observe` mode records without diverting.
- `edge_workers` table (tenant RLS): lure, name, protected site, honeypot origin, mode, options (tiers, hold time, body inspection, excluded paths, allowlist, route, zone), Fernet-sealed edge key, Cloudflare connector, status (generated | deployed | outdated | failed). One Worker per lure. The key is pushed to the sensor with the lure route and returned only on create and rotate.
- `GET /mirage/edge`, `GET /mirage/edge/options`, `GET /mirage/edge/payload-workers` (worker coverage per tool), `POST /mirage/edge/simulate` (decision for one request), `POST /mirage/edge` (operator/admin), `PATCH /mirage/edge/{id}`, `POST /mirage/edge/{id}/rotate-key` (admin), `GET /mirage/edge/{id}/files/worker.js|wrangler.toml` (no secret inside), `POST /mirage/edge/{id}/deploy` (admin; uploads the script with `EDGE_SECRET` and `HONEYPOT_ORIGIN` bindings through the Cloudflare connector, token needs Workers Scripts: Edit; attaching a route stays in Cloudflare), `DELETE /mirage/edge/{id}` (admin; also deletes the script when it was deployed through the connector). All writes are audited as `mirage.edge.*`. The Cloudflare connector's `list_id` is now optional (needed only for blocking).

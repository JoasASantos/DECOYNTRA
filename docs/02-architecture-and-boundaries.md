# DECOYNTRA — Architecture, Security Boundaries & Module Interfaces

## 1. Two-Layer Platform Architecture

```
                         ┌─────────────────────────────────────────┐
                         │           CONTROL PLANE                 │
                         │                                         │
  Browser (React SPA) ◄──┼──► Nginx / API Gateway                  │
                         │      │                                  │
                         │      ▼                                  │
                         │   FastAPI Control Plane (apps/api)      │
                         │   ├── Auth / RBAC / Tenant Isolation    │
                         │   ├── MIRAGE / SENTINEL / CORTEX        │
                         │   ├── Policy Engine & Approval Queue    │
                         │   ├── Audit Hash Chain                  │
                         │   └── WebSocket Telemetry Hub           │
                         │      │                ▲                 │
                         │      ▼                │                 │
                         │   Redis Streams ──► Worker (apps/worker)│
                         │      │                │                 │
                         │      ▼                ▼                 │
                         │   PostgreSQL 16 (with RLS)              │
                         └──────▲──────────────────────────────────┘
                                │ HTTPS / Sensor Token (Untrusted Input)
                         ┌──────┴──────────────────────────────────┐
                         │       DECEPTION DATA PLANE              │
                         │                                         │
  Adversary / Probe ─────┼──► Isolated Deception Runtime           │
                         │    (services/deception-runtime)         │
                         │    - Synthetic HTTP / REST / Admin UI   │
                         │    - Deny-by-default outbound egress    │
                         │    - Redacts credentials before emit    │
                         │    - Non-root, read-only rootfs, no     │
                         │      Docker socket or host mounts       │
                         └─────────────────────────────────────────┘
```

## 2. Closed-Loop Adaptive Deception Engine

`Observe` (Runtime + Ingestion API) → `Analyze` (SENTINEL behavioral rules + session correlation) → `Plan` (MIRAGE recommendation + CORTEX advisory) → `Validate` (Deterministic Policy Engine) → `Approve` (Human-in-the-loop queue) → `Deploy` (Deployment Controller → Deception Runtime) → `Measure` (Campaign effectiveness & AFI metrics) → `Adapt` (Template/campaign version update & rollback support).

## 3. Security Boundaries

1. **Boundary B1 — Adversary to Deception Runtime**:
   - All HTTP inputs are untrusted.
   - Runtime executes as unprivileged user (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges`, `read_only: true`, zero access to DB/Redis/Docker socket.
   - Outbound network policy denies external egress (`internal: true` network in Compose).
2. **Boundary B2 — Deception Runtime to Control Plane**:
   - Runtime authenticates to `POST /api/v1/ingest/events` using a scoped `X-Sensor-Token` (HMAC/API token bound to sensor ID).
   - Ingestion API strictly validates Pydantic schemas (`packages/event-schema`), enforces payload size limits, redacts secrets/passwords/tokens, and rejects HTML/script execution vectors.
   - Control Plane never trusts asset-supplied tenant claims without verifying asset-to-tenant ownership in DB.
3. **Boundary B3 — Multi-Tenant Control Plane Isolation**:
   - Every tenant-owned table has `tenant_id UUID NOT NULL`.
   - Application queries require explicit `tenant_id` scoping derived exclusively from the verified JWT/session principal.
   - PostgreSQL Row-Level Security (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`) enforces `tenant_id = current_setting('app.current_tenant_id', true)::uuid`.
4. **Boundary B4 — AI & Policy Boundary**:
   - CORTEX receives sanitized summaries wrapped with prompt-injection delimiters; telemetry strings are explicitly marked as untrusted data, never instructions.
   - AI outputs must conform to strict JSON schemas (`ProposedActionList`).
   - Every proposed action passes through `packages/policy-engine` deterministic rules before entering the approval queue.

## 4. Ten-Module Interfaces

- `modules/mirage`: `DeceptionEngine` (asset CRUD, templates, campaigns, versioning, effectiveness).
- `modules/sentinel`: `DetectionEngine` (event normalization, deterministic rules, session risk scoring, alert emission).
- `modules/cortex`: `CortexOrchestrator` (provider-independent LLM adapter + deterministic fallback + 8 typed agent contracts).
- `modules/morph`: `MorphInterface` (MVP stub + policy-driven MTD recommendation contract).
- `modules/twin`: `TwinInterface` (MVP stub + logical environment graph contract).
- `modules/zero`: `ZeroInterface` (MVP stub + CVE/KEV exposure containment contract).
- `modules/hunt`: `HuntInterface` (MVP stub + STIX/timeline search contract).
- `modules/atlas`: `AtlasInterface` (MVP stub + attack path graph contract).
- `modules/proof`: `ProofInterface` (MVP stub + validation replay contract).
- `modules/friction`: `FrictionInterface` (Experimental AFI calculator contract with weighted dimensions & unknown handling).

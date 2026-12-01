# DECOYNTRA — MVP Backlog, Roadmap & Architectural Decisions

## 1. MVP Backlog (Phase 1 Vertical Slice)

- [x] **M1**: Monorepo structure, technical documentation, threat model, DB schema, API contracts.
- [x] **M2**: Shared packages (`event-schema`, `policy-engine`, `deception-sdk`, `integration-sdk`).
- [x] **M3**: Core modules (`mirage`, `sentinel`, `cortex`, `friction` experimental AFI) + typed interfaces for `morph`, `twin`, `zero`, `hunt`, `atlas`, `proof`.
- [x] **M4**: FastAPI Control Plane (`apps/api`) with Argon2id auth, JWT/RBAC, multi-tenant RLS migration, ingestion API, Redis Streams producer, WebSocket hub, audit hash chain.
- [x] **M5**: Asynchronous Correlation Worker (`apps/worker`) consuming Redis Streams with DLQ, retry, and SENTINEL evaluation.
- [x] **M6**: Isolated Deception Runtime (`services/deception-runtime`) + Narrowly Scoped Deployment Controller (`services/deployment-controller`).
- [x] **M7**: Docker Compose stack (`infrastructure/docker`, `nginx`, `prometheus`, `otel`) for full local/on-prem deployment.
- [x] **M8**: Modern React + TypeScript + Tailwind SaaS UI (`apps/web`) with Light & Dark (`#090E17` / `#4CE8CA`) themes and 17-route Command Center.
- [x] **M9**: Unit, integration, security (cross-tenant, SSRF, injection, prompt injection, RBAC, container hardening), and E2E vertical-slice tests.

## Known MVP Limitations

1. **Docker Daemon Build Not Executed Live**: Docker Compose configuration and container security hardening are validated via YAML security tests, while live container build/startup was not executed inside the sandbox.
2. **PostgreSQL RLS Verified in Migration SQL**: Local/CI test suite runs against SQLite (`sqlite:///...`) for zero-dependency execution; PostgreSQL `ENABLE/FORCE ROW LEVEL SECURITY` policies are defined in `apps/api/alembic/versions/0001_initial_rls.py` and bound per-request via `set_tenant_rls_context`.
3. **Post-MVP Modules**: `MORPH`, `TWIN`, `ZERO`, `HUNT`, `ATLAS` (full solver), and `PROOF` are explicitly marked as `Planned` in the UI and roadmap.

## 2. 10-Module Implementation Roadmap

| Module | Status | MVP Scope | Post-MVP Target |
| :--- | :--- | :--- | :--- |
| 01 MIRAGE | **Active (MVP)** | Inventory, templates, HTTP/REST/admin/honeytoken decoys, campaigns, lifecycle | Dynamic adaptive template synthesis |
| 02 SENTINEL | **Active (MVP)** | Deterministic rules, session correlation, risk scoring, ATT&CK mapping | Statistical baseline drift & ML clustering |
| 08 CORTEX | **Active (MVP - Rec Only)** | Provider-independent LLM abstraction + deterministic fallback, policy validation, approvals | Optional LangGraph multi-agent DAGs |
| 10 FRICTION | **Experimental (MVP)** | Weighted AFI calculator with explicit unknown handling & confidence | Validated calibration via PROOF benchmarks |
| 03 MORPH | Planned (Interface Ready) | Policy-driven MTD recommendation contract | Controlled service rotation & short-lived IDs |
| 04 TWIN | Planned (Interface Ready) | Digital twin asset/zone schema contract | Graph simulation lab |
| 05 ZERO | Planned (Interface Ready) | CVE/KEV containment contract | Authorized VM API sync |
| 06 HUNT | Planned (Interface Ready) | Event search + STIX export contract | Full investigation workspaces |
| 07 ATLAS | Planned (Preview Graph) | React Flow topology preview with clear observed vs hypothetical separation | Automated choke-point solver |
| 09 PROOF | Planned (Interface Ready) | Replay scenario schema | Continuous isolated validation runner |

## 3. Architectural Decision Records (ADRs)

- **ADR-001 (Modular Monolith + Isolated Runtime)**: Avoid microservices sprawl for MVP; isolate only the untrusted Deception Runtime and async Worker.
- **ADR-002 (Deterministic-First Detection & Policy)**: SENTINEL and Policy Engine must never depend on LLM availability or trust LLM output without deterministic validation.
- **ADR-003 (Zero-Secret Deception Telemetry)**: Secrets submitted to decoy forms are scrubbed at the edge (`deception-runtime`) AND validated/redacted again at `POST /api/v1/ingest/events`.

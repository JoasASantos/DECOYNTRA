# DECOYNTRA — Technical Assumptions & Product Requirements Document (PRD)

## 1. Technical Assumptions

1. **Deployment Topology**: DECOYNTRA runs as a modular monolith Control Plane (`apps/api`), an asynchronous Redis Streams Worker (`apps/worker`), an isolated Deception Data Plane Runtime (`services/deception-runtime`), a narrowly scoped Deployment Controller (`services/deployment-controller`), PostgreSQL 16 (with Row-Level Security), Redis 7, and a React/TypeScript SPA (`apps/web`) behind Nginx.
2. **Untrusted Telemetry Boundary**: All inputs arriving at deception sensors (HTTP paths, headers, query parameters, bodies, user-agents) are treated as hostile, untrusted data. Passwords and authentication secrets submitted to synthetic services are **never stored**—they are redacted/hashed into presence indicators before entering the pipeline.
3. **LLM Independence**: All core detection (SENTINEL), deception serving (MIRAGE), policy validation, and approval workflows execute deterministically without requiring an external LLM API key. When an OpenAI-compatible, Anthropic, or Ollama provider is configured, CORTEX enriches recommendations with bounded token budgets and strict Pydantic schema validation.
4. **Network Isolation**: The `deception-runtime` container attaches only to an isolated `deception_net` bridge (with `internal: true` in production/isolated mode) and communicates telemetry strictly to the ingestion API over an explicit sensor-scoped bearer token; it has zero direct access to PostgreSQL, Redis, or production networks.
5. **Local & CI Testability**: While production uses PostgreSQL + Redis Streams, the backend repository layer and event bus are cleanly abstracted so unit, security, and integration tests can execute deterministically via `pytest` without requiring external cloud services.

## 2. Product Requirements Document (PRD)

### 2.1 Product Identity
- **Name**: DECOYNTRA Adaptive Cyber Deception Platform (`decoyntra.io`)
- **Tagline**: *Make reality the attacker's hardest problem.*
- **Objective**: Reduce compromise probability, increase adversarial friction, improve early behavioral detection, and accelerate human-approved defensive decisions against autonomous and human adversaries.

### 2.2 Non-Goals & Guardrails
- Not a generic SIEM, vulnerability scanner, chatbot, or traditional honeypot dashboard.
- Never claim 100% prevention or definitive attribution to AI.
- Never use real credentials, real customer data, or production secrets as bait.
- Never execute autonomous offensive actions or unrestricted infrastructure changes.

### 2.3 User Personas & RBAC
| Role | Capabilities |
| :--- | :--- |
| `administrator` | Full tenant management, user RBAC, AI provider settings, policy overrides, approvals, asset lifecycle |
| `operator` | Create/deploy/retire deception assets & campaigns, approve/reject low/medium defensive actions |
| `analyst` | Investigate telemetry, sessions, alerts, threat hunting, analyst notes, request CORTEX analyses |
| `viewer` | Read-only access to dashboards, asset inventory, alerts, and reports |

### 2.4 MVP Functional Scope (Phase 1 + Core Vertical Slice)
1. **Authentication & Multi-Tenancy**: Registration, login (Argon2id + JWT + CSRF token for cookie mode), tenant creation, strict tenant-scoped queries + PostgreSQL RLS policies.
2. **MIRAGE (Core Engine)**: Deception asset inventory, synthetic HTTP & REST API templates, fictional portals/honeytokens, campaigns, versioning, health monitoring, lifecycle (`draft` → `deployed` → `paused` → `retired`).
3. **Isolated Deception Runtime**: Serves tenant-isolated synthetic HTTP endpoints on dedicated paths/ports, enforces deny-by-default outbound isolation, captures & redacts telemetry, forwards signed events to Ingestion API.
4. **Event Pipeline**: Ingestion API → Schema validation & redaction → Idempotency check → Redis Stream (`decoyntra:events`) → Correlation Worker → PostgreSQL → WebSocket live feed (`/ws/telemetry`).
5. **SENTINEL (Detection)**: Deterministic rule engine + statistical session frequency/sequence analysis → Risk scoring (0–100), confidence, observed facts vs. inferred objectives, MITRE ATT&CK mapping, real-time alerts.
6. **CORTEX & Policy Engine**: Recommendation-only defensive advisor (deterministic fallback + optional LLM providers), strict schema output, deterministic policy validator, human-in-the-loop approval queue.
7. **Tamper-Evident Audit Log**: Hash-chained (`prev_hash` + `entry_hash`) immutable audit records for auth, asset lifecycle, policy checks, approvals, and AI runs.
8. **Modern SaaS Frontend**: Dark (`#090E17` / `#111B29` / `#4CE8CA`) and Light modes, persistent 17-item command center sidebar, explicit "Planned" indicators for post-MVP modules.

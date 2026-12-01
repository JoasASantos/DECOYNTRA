# DECOYNTRA — Adaptive Cyber Deception Platform

> **Make reality the attacker's hardest problem.**

DECOYNTRA is an AI-native, multi-tenant **Adaptive Cyber Deception Platform** (`decoyntra.io`) designed to detect, understand, deceive, delay, and contain autonomous and human adversaries inside authorized environments.

## Architecture Overview

- **Control Plane (`apps/api`, `apps/worker`)**: FastAPI, SQLAlchemy 2.0, PostgreSQL (with Row-Level Security), Redis Streams, Argon2id + JWT + CSRF auth, RBAC (`administrator`, `operator`, `analyst`, `viewer`), tamper-evident hash-chained audit logs, and WebSocket live telemetry (`/ws/telemetry`).
- **Deception Data Plane (`services/deception-runtime`, `services/deployment-controller`)**: Isolated synthetic HTTP/REST/IMDS/MCP deception runtime running non-root (`uid 10001`), `read_only: true`, `cap_drop: [ALL]`, deny-by-default egress (`internal: true` network), and zero database/Redis credentials. Secrets submitted to synthetic portals are redacted before leaving the sensor.
- **Command Center UI (`apps/web`)**: React, TypeScript, Vite, Tailwind CSS, Recharts, React Flow, TanStack Query — featuring modern SaaS **Dark (`#090E17` / `#111B29` / `#4CE8CA`)** and **Light** themes.

## Module Status (MVP & Roadmap)

| Code | Module | Status |
| :--- | :--- | :--- |
| 01 | **MIRAGE** (Adaptive Deception Engine) | **Active (MVP)** |
| 02 | **SENTINEL** (Adversarial Behavior Detection) | **Active (MVP)** |
| 08 | **CORTEX** (Recommendation-Only AI & Policy Approvals) | **Active (MVP)** |
| 10 | **FRICTION** (Adversarial Friction Index) | **Experimental (MVP)** |
| 03–07, 09 | **MORPH, TWIN, ZERO, HUNT, ATLAS, PROOF** | **Planned (Interfaces in `modules/`)** |

## Quick Start (Docker Compose)

```bash
docker compose -f infrastructure/docker/docker-compose.yml up --build
```

- Web Command Center: `http://localhost:3000`
- Control Plane API & OpenAPI Docs: `http://localhost:8000/docs`
- Isolated Deception Runtime: `http://localhost:8081/healthz`
- Prometheus: `http://localhost:9090`

## Local Development (Without Docker)

```bash
# 1. Backend API
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
PYTHONPATH=apps/api:packages/event-schema:packages/policy-engine:packages/deception-sdk:packages/integration-sdk:modules \
  .venv/bin/uvicorn app.main:app --reload --port 8000

# 2. Frontend (in another terminal)
cd apps/web && npm install && npm run dev
```

## Running Tests

```bash
.venv/bin/pytest -v
```

## Documentation

- [Technical Assumptions & PRD](docs/01-assumptions-and-prd.md)
- [Architecture, Security Boundaries & Interfaces](docs/02-architecture-and-boundaries.md)
- [Threat Model](docs/03-threat-model.md)
- [Database Schema & API Contracts](docs/04-database-and-api-contracts.md)
- [MVP Backlog, Roadmap & ADRs](docs/05-mvp-backlog-and-roadmap.md)

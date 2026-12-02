# DECOYNTRA

> **The defensive layer for the autonomous threat era.**

DECOYNTRA is an AI-native, multi-tenant **Adaptive Cyber Deception Platform** (`decoyntra.io`) designed to detect, understand, deceive, delay, and contain autonomous and human adversaries inside authorized environments.

## Screenshots

![Command Center: live hostile activity, who is attacking and the live feed](docs/screenshots/command-center.png)

| | |
|---|---|
| ![Offensive AI agents: an Artex agent held in the honeypot](docs/screenshots/offensive-agents.png) | ![Edge diversion: Cloudflare Worker, request simulator and payload workers](docs/screenshots/edge-diversion.png) |
| **Offensive AI agents** — what each framework tried and what DECOYNTRA did: tarpit, maze, canaries, honeypot diversion, exploits that "worked". | **Edge diversion** — a Cloudflare Worker recognises agents such as Artex on the first request and moves them into a lure. |
| ![Attack graph from real telemetry](docs/screenshots/attack-graph.png) | ![Deception fabric: lures and their counter-agent settings](docs/screenshots/deception-fabric.png) |
| **Attack graph** — origin, tooling, session, technique and lure, with the kill chain reached. | **Deception fabric** — isolated synthetic lures, templates, edge Workers, honeytokens and coverage. |
| ![Adaptive deception: observe, recommend, apply, measure](docs/screenshots/adaptive-deception.png) | ![Sign-in](docs/screenshots/sign-in.png) |
| **Adaptive deception** — recommendations, autopilot under policy and measured before/after effect. | **Sign-in** — tenant-isolated workspaces, Argon2id, row-level security. |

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

## Offensive AI Agent Detection & SIEM/TI Connectors

DECOYNTRA's thesis is an agent that fights offensive agents. Every request that reaches a decoy is matched against a
catalog of **~1,100 offensive-AI-agent fingerprints** (100+ frameworks, cross-checked against the [Offsec Harness Index](https://offsecharnesses.ai): ARTEX, PentAGI, HexStrike, NeuroSploit,
CyberStrikeAI, Cairn, …) built from MIT-licensed research — see [`packages/agent-signatures/NOTICE.md`](packages/agent-signatures/NOTICE.md).

- **Sensor-side, pre-redaction matching** (`services/deception-runtime`): some fingerprints are the frameworks' own canary
  credentials, which redaction would erase. Only signature IDs leave the sensor; the control plane resolves them from its
  own catalog (unknown IDs dropped) and re-matches redacted telemetry as defense in depth.
- **Tiers**: `T1` framework-exclusive literal → `SENTINEL-AGENT-001` (critical, framework attribution);
  `T2` shared agent technique → `SENTINEL-AGENT-002`; `T3`/reported IPs → context only, never escalation.
- **Live connectors** (`/api/v1/connectors`, per tenant, secrets Fernet-encrypted, SSRF-checked incl. DNS resolution):
  Elastic (`_bulk` ECS), Splunk HEC, Microsoft Sentinel (Logs Ingestion API / DCR), MISP (push events, pull attributes),
  remote TAXII 2.1 (push/pull). New alerts fan out automatically at/above each connector's `min_severity` through a
  durable outbox: SIEM outages are retried with exponential backoff and dead-lettered, never silently dropped.
- **Counter-agent deception**: once a lure recognises an agent it engages it with an escalating tarpit, an endless
  synthetic API maze and session-unique canary credentials; any canary replay links sessions (`SENTINEL-CANARY-*`).
- **Deception-as-code**: connect GitHub and plant decoy `.env`/config/runbook files through pull requests; a used key
  is traced back to the exact repository and path.
- **More tools**: Slack, Teams, PagerDuty, Jira, signed webhooks, Cloudflare IP lists and CrowdStrike Falcon IOCs.
- **TAXII 2.1 server** at `/taxii2/` (collections `agent-signatures`, `tenant-indicators`) for Sentinel TI / OpenCTI / MISP pulls.
- Refresh the catalog: clone both upstreams and run `python scripts/import_agent_signatures.py --threatdefence <dir> --raven <dir>`.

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
PYTHONPATH=apps/api:packages/event-schema:packages/policy-engine:packages/deception-sdk:packages/integration-sdk:packages/agent-signatures:modules \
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

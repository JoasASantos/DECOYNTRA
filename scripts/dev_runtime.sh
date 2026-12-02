#!/usr/bin/env bash
# Local deception runtime (sensor) wired to the dev control plane on :8010.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="services/deception-runtime:packages/event-schema:packages/deception-sdk:packages/agent-signatures"
export CONTROL_PLANE_INGEST_URL="${CONTROL_PLANE_INGEST_URL:-http://localhost:${API_PORT:-8010}/api/v1/ingest/events}"
exec .venv/bin/uvicorn runtime.main:app --port "${RUNTIME_PORT:-8081}" --reload --reload-dir services/deception-runtime --reload-dir packages

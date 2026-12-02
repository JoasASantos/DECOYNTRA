#!/usr/bin/env bash
# Local control-plane API for development (SQLite, inline connector dispatch off by default).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="apps/api:packages/event-schema:packages/policy-engine:packages/deception-sdk:packages/integration-sdk:packages/agent-signatures:modules"
export DECOYNTRA_ENV="${DECOYNTRA_ENV:-development}"
export DATABASE_URL="${DATABASE_URL:-sqlite:///./decoyntra_local.db}"
exec .venv/bin/uvicorn app.main:app --reload --port "${API_PORT:-8010}" --reload-dir apps/api --reload-dir packages --reload-dir modules

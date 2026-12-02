#!/usr/bin/env bash
# Local deployment controller: the only component allowed to change routes on the deception runtime.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="services/deployment-controller"
export DECEPTION_RUNTIME_URL="${DECEPTION_RUNTIME_URL:-http://localhost:${RUNTIME_PORT:-8081}}"
exec .venv/bin/uvicorn controller.main:app --port "${CONTROLLER_PORT:-8090}" --reload --reload-dir services/deployment-controller

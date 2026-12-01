#!/usr/bin/env bash
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)/apps/web"
export DECOYNTRA_API_URL="${DECOYNTRA_API_URL:-http://localhost:${API_PORT:-8010}}"
exec npm run dev -- --port 5173 --strictPort

#!/usr/bin/env bash
# Run the test suite against PostgreSQL 16 with RLS enforced: migrations as the owner, the API as a role that cannot
# bypass RLS. Starts a throwaway local container (127.0.0.1:55432) unless TEST_PG_OWNER_URL is already set.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ -z "${TEST_PG_OWNER_URL:-}" ]]; then
  docker rm -f decoyntra-pg-test >/dev/null 2>&1 || true
  docker run -d --name decoyntra-pg-test -p 127.0.0.1:55432:5432 -e POSTGRES_USER=decoyntra_owner \
    -e POSTGRES_PASSWORD=owner_test_only -e POSTGRES_DB=decoyntra_test postgres:16-alpine >/dev/null
  for _ in $(seq 1 30); do docker exec decoyntra-pg-test pg_isready -U decoyntra_owner -d decoyntra_test >/dev/null 2>&1 && break; sleep 1; done
  sleep 1
  docker exec -i decoyntra-pg-test psql -q -U decoyntra_owner -d decoyntra_test -v ON_ERROR_STOP=1 \
    -v app_password="'app_test_only'" < infrastructure/postgres/app-role.sql
  export TEST_PG_OWNER_URL="postgresql+psycopg://decoyntra_owner:owner_test_only@127.0.0.1:55432/decoyntra_test"
  export TEST_PG_APP_URL="postgresql+psycopg://decoyntra_app:app_test_only@127.0.0.1:55432/decoyntra_test"
  trap 'docker rm -f decoyntra-pg-test >/dev/null 2>&1 || true' EXIT
fi
PY="${PYTHON:-.venv/bin/python}"
"$PY" -m pytest -q "$@"

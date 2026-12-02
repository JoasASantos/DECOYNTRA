#!/usr/bin/env bash
# Restore a DECOYNTRA dump into the compose PostgreSQL. DESTRUCTIVE: drops existing objects.
# Usage: scripts/restore_postgres.sh <dump_file> [--yes]
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-infrastructure/docker/docker-compose.yml}"
SERVICE="${PG_SERVICE:-postgres}"
PG_USER="${POSTGRES_USER:-decoyntra}"
PG_DB="${POSTGRES_DB:-decoyntra}"
FILE="${1:?usage: restore_postgres.sh <dump_file> [--yes]}"

[ -f "$FILE" ] || { echo "file not found: $FILE" >&2; exit 1; }
if [ -f "$FILE.sha256" ]; then
  if command -v shasum >/dev/null; then (cd "$(dirname "$FILE")" && shasum -a 256 -c "$(basename "$FILE").sha256"); \
  else (cd "$(dirname "$FILE")" && sha256sum -c "$(basename "$FILE").sha256"); fi
fi

if [ "${2:-}" != "--yes" ]; then
  read -r -p "This will OVERWRITE database '$PG_DB'. Type the database name to continue: " ans
  [ "$ans" = "$PG_DB" ] || { echo "aborted"; exit 1; }
fi

docker compose -f "$COMPOSE_FILE" exec -T "$SERVICE" pg_restore -U "$PG_USER" -d "$PG_DB" --clean --if-exists --no-owner < "$FILE"
echo "restore complete from: $FILE"

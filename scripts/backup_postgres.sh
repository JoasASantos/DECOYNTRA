#!/usr/bin/env bash
# Backup the DECOYNTRA PostgreSQL database from the compose stack (custom-format dump + sha256).
# Usage: scripts/backup_postgres.sh [output_dir]   (default: ./backups)
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-infrastructure/docker/docker-compose.yml}"
SERVICE="${PG_SERVICE:-postgres}"
PG_USER="${POSTGRES_USER:-decoyntra}"
PG_DB="${POSTGRES_DB:-decoyntra}"
OUT_DIR="${1:-backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

mkdir -p "$OUT_DIR"
umask 077
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="$OUT_DIR/decoyntra_${STAMP}.dump"

docker compose -f "$COMPOSE_FILE" exec -T "$SERVICE" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc --no-owner > "$FILE"
[ -s "$FILE" ] || { echo "backup empty, aborting" >&2; rm -f "$FILE"; exit 1; }

if command -v shasum >/dev/null; then shasum -a 256 "$FILE" > "$FILE.sha256"; else sha256sum "$FILE" > "$FILE.sha256"; fi
find "$OUT_DIR" -name 'decoyntra_*.dump*' -mtime +"$RETENTION_DAYS" -delete
echo "backup written: $FILE"

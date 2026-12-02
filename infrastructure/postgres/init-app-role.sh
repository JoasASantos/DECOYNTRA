#!/bin/sh
# docker-entrypoint-initdb.d hook: create the API's least-privilege role on first start of the database volume.
set -eu
: "${POSTGRES_APP_PASSWORD:?set POSTGRES_APP_PASSWORD for the decoyntra_app role}"
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v app_password="'${POSTGRES_APP_PASSWORD}'" \
  -f /docker-entrypoint-initdb.d/app-role.sql.inc

#!/bin/sh
set -eu

app_password="${KSECPROOF_APP_PASSWORD:-change-me-in-local-only}"
psql \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=app_password="$app_password" <<'SQL'
SELECT format(
  'DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = %L) THEN CREATE ROLE %I LOGIN PASSWORD %L; END IF; END $$;',
  'ksecproof_app',
  'ksecproof_app',
  :'app_password'
) \gexec
SQL

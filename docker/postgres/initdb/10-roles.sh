#!/bin/sh
# Creates the least-privilege application role and the disposable test database.
# Runs automatically on first start of the Postgres container (docker-entrypoint-initdb.d)
# and is reused by CI. Requires POSTGRES_USER, POSTGRES_DB and SENTINEL_APP_DB_PASSWORD.
set -eu
: "${SENTINEL_APP_DB_PASSWORD:?SENTINEL_APP_DB_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$SENTINEL_APP_DB_PASSWORD" <<'EOSQL'
SELECT 'CREATE ROLE sentinel_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') \gexec
ALTER ROLE sentinel_app PASSWORD :'app_pw';
SELECT 'CREATE DATABASE sentinel_test OWNER ' || quote_ident(current_user)
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'sentinel_test') \gexec
EOSQL

for db in "$POSTGRES_DB" sentinel_test; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" -v owner="$POSTGRES_USER" <<'EOSQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentinel_app;
SELECT format('GRANT CONNECT ON DATABASE %I TO sentinel_app', current_database()) \gexec
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinel_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO sentinel_app;
EOSQL
done

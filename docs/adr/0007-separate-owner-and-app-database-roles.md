# ADR 0007: Separate schema-owner and least-privilege application database roles

Status: accepted (as implemented in `docker/postgres/initdb/10-roles.sh`,
`services/api/migrations/versions/0001_initial_schema.py`, `services/api/migrations/env.py`)

## Context

Audit trails (`audit_log`, `incident_action`) and stored events should not be rewritable by the
running application, and a bug or injection in the app should not be able to alter the schema.

## Decision

* `sentinel_owner` (the PostgreSQL `POSTGRES_USER`) owns the database and runs migrations via
  `MIGRATION_DATABASE_URL`.
* `sentinel_app` is created by the init script with `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT`. `CREATE` on schema `public` is revoked from `PUBLIC`; default privileges grant
  `SELECT, INSERT, UPDATE, DELETE` on owner-created tables and `USAGE, SELECT` on sequences.
* Migration 0001 grants table privileges to `sentinel_app` and then revokes `UPDATE, DELETE,
  TRUNCATE` on `audit_log`, `UPDATE, TRUNCATE` on `incident_action` and `event`, and everything
  except `SELECT` on `alembic_version`.
* Triggers (`sentinel_block_mutation`) reject `UPDATE`/`DELETE` on `audit_log` and `UPDATE` on
  `incident_action` and `event` for every role.
* The runtime connects with `DATABASE_URL` as `sentinel_app`.

## Consequences

* The app cannot create or alter tables, rewrite audit history or modify stored events.
  It can still delete events and incident actions (needed for retention, purge and cascades).
* Migrations must run with owner credentials. In the compose setup the app container receives
  `MIGRATION_DATABASE_URL` so it can migrate on start; the owner password is therefore present in
  the app container's environment, which reduces the separation for a compromised app process.
* New tables in later migrations inherit grants through default privileges, but any
  append-only restrictions must be added explicitly per table.
* Outside Docker, the grants in the migration apply only if the `sentinel_app` role exists
  when the migration runs.

## Alternatives considered

* **Single superuser/owner connection**: simplest, but any app-level compromise can rewrite
  the audit trail and schema.
* **Row-level security**: unnecessary for a single-tenant, single-owner application.

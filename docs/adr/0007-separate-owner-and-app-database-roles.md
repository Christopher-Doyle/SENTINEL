# ADR 0007: Separate schema-owner and least-privilege application database roles

Status: accepted (as implemented in `docker/postgres/initdb/10-roles.sh`,
`services/api/migrations/versions/0001_initial_schema.py`, `services/api/migrations/env.py`,
`docker-compose.yml`, `Dockerfile`; updated 2026-12-01 for the one-shot migration container,
commit `7f7fc0c`)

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
* Under Docker Compose, migrations run in a separate one-shot `migrate` service that holds
  `MIGRATION_DATABASE_URL` and exits; the long-running `app` service starts only after it has
  completed successfully (`depends_on: condition: service_completed_successfully`) and receives
  only `DATABASE_URL`. The image `CMD` runs `cli migrate` before serving only when
  `MIGRATION_DATABASE_URL` is set.

## Consequences

* The app cannot create or alter tables, rewrite audit history or modify stored events.
  It can still delete events and incident actions (needed for retention, purge and cascades).
* Migrations must run with owner credentials. In the Compose setup they are held only by the
  short-lived `migrate` container, so a compromised app process does not find the owner password
  in its environment. This was checked by hand when the change was made (`migrate` exited 0, `app`
  became healthy, and no owner URL was present in the app container's environment); no automated
  test covers it.
* `sentinel_owner` is the postgres image's `POSTGRES_USER`, which is a superuser. A superuser can
  disable the append-only triggers, so the separation above is what protects them. Making the
  owner a non-superuser would need a different bootstrap and is not done.
* A standalone `docker run` of the image with `MIGRATION_DATABASE_URL` set migrates in the serving
  container, which then keeps owner credentials for its lifetime. Run the migration as a separate
  container instead.
* New tables in later migrations inherit grants through default privileges, but any
  append-only restrictions must be added explicitly per table.
* Outside Docker, the grants in the migration apply only if the `sentinel_app` role exists
  when the migration runs.

## Alternatives considered

* **Single superuser/owner connection**: simplest, but any app-level compromise can rewrite
  the audit trail and schema.
* **Row-level security**: unnecessary for a single-tenant, single-owner application.

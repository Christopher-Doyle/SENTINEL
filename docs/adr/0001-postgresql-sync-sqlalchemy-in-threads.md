# ADR 0001: PostgreSQL with synchronous SQLAlchemy in worker threads

Status: accepted (as implemented in `services/api/sentinel_api/db.py`, `services/runtime.py`,
`services/pipeline.py`)

## Context

SENTINEL stores events, detections and incidents that must stay consistent with each other: a
batch of events, the detections derived from it, the incident updates and the live-stream
notifications should be committed together or not at all. Ingestion must deduplicate across
batches and restarts. The API is FastAPI (async), but most work is short CRUD plus one CPU- and
I/O-bound pipeline.

## Decision

* Use PostgreSQL 16 as the only datastore. Rely on its features directly: `INSERT ... ON CONFLICT
  DO NOTHING RETURNING` on unique fingerprints, `SELECT ... FOR UPDATE`, JSONB columns,
  `date_trunc`/`date_bin` for aggregates, triggers for append-only tables.
* Use synchronous SQLAlchemy 2.x with psycopg (2.1 since December 2026, 2.0 at first). Sync
  endpoints run in Starlette's thread pool; async code calls blocking work through
  `asyncio.to_thread`.
* Process ingestion through bounded in-process `asyncio.Queue`s and a **single** pipeline
  consumer. Each batch (<= `BATCH_SIZE`, max 500 records) is processed by `process_batch` inside
  one `session_scope()` transaction; transient `OperationalError`s are retried (0.5 s, 1.5 s, 4 s).
* Schema is owned by Alembic migrations; the application never creates tables.

## Consequences

* A batch is atomic: partial failures cannot leave detections without events or incidents
  without notifications. Re-processing is idempotent thanks to fingerprints.
* With one consumer, detection and correlation for different batches never race. HTTP
  mutations still run concurrently, so incidents and rules use optimistic version checks and
  correlation locks candidate incidents.
* Throughput is bounded by one thread doing one transaction at a time. Adequate for a
  single-user lab; not a design for high-volume ingestion.
* Queues live in process memory: queued work is lost on restart and is marked `interrupted`
  at the next start (`Runtime.recover_interrupted`).
* Tests that touch the database need a real PostgreSQL (`TEST_DATABASE_URL`); SQLite is not a
  substitute because of the PostgreSQL-specific SQL.

## Alternatives considered

* **Async SQLAlchemy / asyncpg**: avoids thread hops but makes the pure, synchronous detector
  library harder to call inside a transaction and adds async-session pitfalls; no clear benefit
  at this scale.
* **SQLite**: simpler deployment, but lacks the concurrency, `FOR UPDATE`, JSONB and role model used here.
* **External queue (Redis, Kafka) and separate worker processes**: more moving parts than a
  single-machine lab needs.

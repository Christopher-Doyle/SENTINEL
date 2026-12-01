# SENTINEL architecture

SENTINEL is a single-owner, local-first lab for ingesting security telemetry (seeded synthetic
scenarios or authorised JSONL/CSV files), running deterministic detection rules, correlating
detections into incidents and supporting analyst triage. It is a learning and demonstration
tool: findings are rule-based heuristics, not attributions, and the hardening described below
is scoped to a loopback-bound lab, not a production deployment.

Related documents: [detection-rules.md](detection-rules.md), [api.md](api.md), [adr/](adr/).

## 1. Components

| Component | Location | Responsibility |
| --- | --- | --- |
| Detector library | `services/detector/sentinel_detector/` | Pure logic with no I/O. `envelope.py` (event kinds, `NormalisedEvent`, `RuleEvent`), `normalise.py` (validation, redaction, fingerprints), `rules.py` (ST-R001..ST-R005), `scoring.py` (explainable scores and severity bands), `lifecycle.py` (incident state machine, correlation predicate, export masking), `synthetic.py` (seeded scenarios). |
| API application | `services/api/sentinel_api/main.py` | FastAPI app factory: middleware stack, routers, SPA static serving, lifespan (seed rules, print generated token, start runtime). |
| Configuration | `config.py` | Typed `Settings` from environment / `.env` (pydantic-settings). |
| Persistence | `db.py`, `models.py`, `services/api/migrations/` | Sync SQLAlchemy 2.1 engine and sessions; ORM models; Alembic migration `0001` owns the schema. The app never creates tables. |
| Security | `security.py` | Owner access token, server-side sessions, CSRF + Origin check, in-memory rate limiters, security headers, body-size limits. |
| Errors / logging | `errors.py`, `observability.py` | Canonical error envelope; JSON logs with correlation IDs and secret redaction. |
| Routers | `routers/system.py`, `session.py`, `ingest.py`, `analysis.py` | HTTP surface (see [api.md](api.md)). |
| Ingestion | `services/ingestion.py` | Filename sanitising, format detection, content sniffing, streaming JSONL/CSV parsing, local-import path confinement. |
| Pipeline | `services/pipeline.py` | `process_batch`: normalise -> dedupe -> store -> detect -> correlate, in one transaction. |
| Runtime | `services/runtime.py` | In-process bounded queues, import worker, pipeline worker, replay engine, maintenance loop, restart recovery. |
| Workflow | `services/workflow.py` | Incident PATCH (state machine + optimistic versioning), rule seeding/update/dry-run, purge. |
| Read side | `services/queries.py`, `services/stats.py` | List/detail queries, cursor pagination, timeline assembly, dashboard aggregates. |
| Reports | `services/reports.py` | Markdown/JSON incident export with masking (pseudonyms keyed by a per-install secret salt from `AccessToken.mask_salt`) and Markdown escaping/defanging. |
| Audit / outbox | `services/audit.py` | `audit()` rows, `publish()` outbox rows for SSE, stream pruning. |
| CLI | `cli.py` | `migrate`, `seed`, `purge`, `maintenance`, `export-openapi`. |
| Dashboard | `apps/dashboard/` | React 19 + TypeScript + Vite SPA (Recharts, lucide-react). Built into `apps/dashboard/dist` and served by the API. |
| Database | `docker-compose.yml` service `db` | PostgreSQL 16; init script `docker/postgres/initdb/10-roles.sh` creates the `sentinel_app` role and `sentinel_test` DB. |

### Component diagram

```mermaid
flowchart LR
    subgraph Browser
        SPA["Dashboard SPA<br/>React 19 + Vite build"]
    end

    subgraph App["app container / python -m sentinel_api.main"]
        MW["Middleware<br/>Correlation, TrustedHost,<br/>BodySizeLimit, SecurityHeaders"]
        R["Routers<br/>system, session, ingest, analysis"]
        SEC["security.py<br/>sessions, CSRF, rate limits"]
        SVC["services<br/>workflow, queries, stats, reports"]
        RT["Runtime<br/>job_queue, batch_queue,<br/>import worker, pipeline worker,<br/>replay task, maintenance"]
        PL["pipeline.process_batch"]
        DET["sentinel_detector<br/>normalise, rules, scoring,<br/>lifecycle, synthetic"]
        STATIC["Static files<br/>apps/dashboard/dist"]
    end

    DB[("PostgreSQL 16<br/>role sentinel_app")]
    FS[["DATA_DIR/uploads<br/>LOCAL_IMPORTS_DIR"]]

    SPA -- "fetch JSON + X-CSRF-Token" --> MW
    SPA -- "EventSource /api/v1/stream" --> MW
    MW --> R
    MW --> STATIC
    R --> SEC
    R --> SVC
    R -- "submit import / start replay" --> RT
    RT -- "read file" --> FS
    R -- "write upload .part" --> FS
    RT --> PL
    PL --> DET
    SVC --> DET
    PL -- "one transaction per batch" --> DB
    SVC --> DB
    SEC --> DB
    R -- "poll stream_event" --> DB
```

## 2. Ingestion to live update

Sources of records:

* **Upload**: `POST /api/v1/sources/import` streams the multipart file to
  `DATA_DIR/uploads/<job_id>.part` while hashing it, creates `source` + `import_job` rows and
  enqueues the job ID on `job_queue`.
* **Local import**: `POST /api/v1/sources/import-local` resolves a file name strictly inside
  `Settings.imports_dir` (`LOCAL_IMPORTS_DIR`, default `DATA_DIR/imports`).
* **Replay**: `POST /api/v1/replay/start` generates a seeded scenario
  (`synthetic.generate`) whose timeline starts 30 minutes before "now", then a replay task feeds
  it in real time scaled by `speed` (`BASE_REPLAY_SECONDS = 30`, so speed 1.0 replays 30 minutes
  in about 30 s).
* **CLI seed**: `python -m sentinel_api.cli seed` calls `process_batch` directly, without the runtime.

### Sequence diagram

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant API as FastAPI router
    participant JQ as job_queue
    participant IW as Import worker
    participant BQ as batch_queue
    participant PW as Pipeline worker (thread)
    participant DB as PostgreSQL
    participant SSE as /api/v1/stream

    B->>API: POST /sources/import (file, consent, CSRF)
    API->>DB: INSERT source, import_job, audit_log, stream_event(import.status)
    API->>JQ: put_nowait(job_id) (429 if full)
    API-->>B: 202 {import_job_id}
    JQ->>IW: job_id
    IW->>DB: job.status = running, stream_event(import.status)
    loop chunks of BATCH_SIZE rows
        IW->>IW: iter_jsonl / iter_csv (line + row limits)
        IW->>BQ: await put(Batch) (backpressure when full)
    end
    IW->>BQ: FinalizeImport
    BQ->>PW: Batch
    Note over PW,DB: session_scope(): one transaction
    PW->>PW: normalise_record (validate, redact, fingerprint)
    PW->>DB: INSERT event ... ON CONFLICT (fingerprint) DO NOTHING RETURNING
    PW->>DB: load rule window + prior detections (RuleContext)
    PW->>PW: run_event_rules (ST-R001 before ST-R002), ST-R005 series
    PW->>DB: INSERT detection ON CONFLICT (fingerprint) DO NOTHING, detection_event
    PW->>DB: correlate: SELECT active incidents FOR UPDATE, insert/update incident, incident_action
    PW->>DB: INSERT stream_event (detection.created, incident.*, ingest.batch)
    PW->>DB: COMMIT
    loop every 1 s (0.05 s while rows flow)
        SSE->>DB: SELECT stream_event WHERE id > cursor LIMIT 100
        SSE-->>B: id: N / data: {type, resource_id, payload}
    end
    B->>API: GET snapshot (incidents, overview, ...) via useLiveRefresh
```

Steps in detail (`services/pipeline.py`):

1. **Parse** (`ingestion.py`): UTF-8 only, BOM tolerated, per-line byte limit (`MAX_LINE_BYTES`),
   row limit (`MAX_ROWS_PER_IMPORT`), JSON without `NaN`/`Infinity` and with duplicate keys
   rejected; CSV with 1-64 unique header columns and strict quoting. Bad rows become
   `RawItem.parse_error` and are recorded as `import_reject` rows (max 1000 per job).
2. **Normalise** (`normalise.normalise_record`): timezone-aware ISO 8601 time required (from
   `event_time`, `timestamp` or `time`), at most 5 minutes in the future and at most 3650 days old;
   `kind` must be one of `auth.success`, `auth.failure`, `process.start`, `network.connection`,
   `file.access`, `system.info`; actor/asset NFKC-normalised and case-folded (max 128 chars);
   IP parsed by `ipaddress`; nested data limited (depth 6, 100 keys, 100 list items, 2048-char
   strings, 16 KiB serialised); secret-like keys and inline `password=`/`Bearer` values replaced
   with `[REDACTED]`; `__proto__`, `constructor`, `prototype` keys rejected.
3. **Dedupe**: `fingerprint` (unique column) is `sha256("v1|synthetic|<dedupe_key>")` for synthetic
   records, `sha256("v1|<source_kind>|id|<event_id>")` when the record carries `event_id`, otherwise a
   hash of the canonical normalised content. In-batch duplicates are dropped before insert;
   cross-batch duplicates are dropped by `ON CONFLICT DO NOTHING`. `raw_hash` (SHA-256 of the raw
   line) is kept as tamper evidence.
4. **Detect**: only for newly inserted rows. The window is loaded by entity (auth events for the
   batch's actors, process starts for the batch's assets) with each rule's look-back, plus existing
   detections within +/- 1 day for suppression and ST-R001 priors for ST-R002. See
   [detection-rules.md](detection-rules.md).
5. **Correlate** (`correlate_detection`): attach to an active incident with the same `is_demo`
   flag that shares an actor or asset and whose `[first_seen, last_seen]` overlaps the detection
   window padded by 30 minutes; otherwise open a new incident. Incident score/severity are
   recomputed from all its detections.
6. **Outbox**: `publish()` adds `stream_event` rows in the same transaction.
7. **SSE**: the stream endpoint polls committed `stream_event` rows and forwards them.

## 3. Data model

Defined in `services/api/sentinel_api/models.py`, created by
`services/api/migrations/versions/0001_initial_schema.py`.

| Table | Purpose | Key columns / constraints |
| --- | --- | --- |
| `source` | A telemetry origin | `kind` in (`synthetic`, `file_import`) (check); `authorised`, `is_demo` |
| `import_job` | One file import | FK `source_id` (cascade); `origin` upload/local; `sha256`; `status` queued/running/completed/failed/interrupted; counters |
| `import_reject` | Rejected rows of a job | FK `import_job_id` (cascade); `line_no`, `field`, `reason`, printable `excerpt` |
| `replay_run` | One synthetic replay | FK `source_id` (cascade); `scenario`, `seed`, `speed`, `status`, `events_total`, `events_emitted` |
| `event` | Normalised event (immutable) | FK `source_id` (cascade); `fingerprint` unique; `raw_hash`; `data_json`, `raw_json` (JSONB, redacted); `schema_version`, `is_demo`; indexes on (`event_time`,`id`), (`kind`,`event_time`), (`actor`,`event_time`), (`asset`,`event_time`), `ip`, `received_at`, `source_id`; trigger blocks UPDATE; app role has no UPDATE/TRUNCATE |
| `rule` | Current config of each built-in rule | PK `id` (`ST-R00x`); `version`, `enabled`, `severity`, `config_json` |
| `rule_revision` | Rule history | FK `rule_id` (cascade); unique (`rule_id`, `version`); `changed_by`, `note` |
| `detection` | One rule match | FK `rule_id` (no cascade); `rule_version`; `score` 0-100 (check); `explanation_json`, `score_json`; `entity_key`; `fingerprint` unique; `is_demo`; indexes (`rule_id`,`entity_key`,`window_end`), `actor`, `asset`, `detected_at` |
| `detection_event` | Evidence links | PK (`detection_id`,`event_id`); FK detection (cascade), FK event (**RESTRICT**: evidence events cannot be deleted while linked); `position` |
| `incident` | Correlated case | `status` and `severity` checks; `risk_score`, `score_json`, `first_seen`, `last_seen`, `assignee`, `resolution`, `version` (optimistic lock), `is_demo`; indexes (`status`,`severity`), `last_seen` |
| `incident_detection` | Incident membership | PK (`incident_id`,`detection_id`); `detection_id` unique (a detection belongs to one incident); both FKs cascade |
| `incident_action` | Incident audit trail | FK `incident_id` (cascade); trigger blocks UPDATE; app role has no UPDATE/TRUNCATE |
| `audit_log` | System audit trail | trigger blocks UPDATE and DELETE; app role has no UPDATE/DELETE/TRUNCATE |
| `analyst_session` | Server-side sessions | `token_hash` unique (SHA-256), `csrf_hash`, `expires_at`, `revoked` |
| `stream_event` | SSE outbox | `id` BIGINT identity (the SSE cursor), `type`, `resource_id`, `payload`, `occurred_at` |

```mermaid
erDiagram
    source ||--o{ import_job : has
    import_job ||--o{ import_reject : has
    source ||--o{ replay_run : has
    source ||--o{ event : has
    rule ||--o{ rule_revision : versions
    rule ||--o{ detection : produced
    detection ||--o{ detection_event : evidence
    event ||--o{ detection_event : "referenced by"
    incident ||--o{ incident_detection : groups
    detection ||--o| incident_detection : "member of"
    incident ||--o{ incident_action : "audit trail"
```

Data lifecycle:

* **Retention** (`Runtime.run_maintenance`, every 300 s): deletes events with
  `received_at` older than `RETENTION_DAYS` **that are not evidence** of any detection, prunes
  `stream_event` (older than 1 hour, or beyond the newest 5000 IDs) and sessions expired for more
  than 1 day.
* **Purge** (`workflow.purge`, `POST /api/v1/data/purge` or CLI): deletes incidents, detections,
  events, import jobs, finished replay runs and unused sources for scope `demo`, `imported` or
  `all`; requires the typed confirmation `PURGE <SCOPE>`. `audit_log` rows are never deleted.

## 4. Concurrency model

* **One process, one event loop.** Uvicorn runs the FastAPI app. Synchronous endpoints and
  dependencies (most routers, `get_db`) run in Starlette's thread pool; async endpoints
  (imports, replay control, SSE, readiness) offload blocking work with `asyncio.to_thread`.
* **Sync SQLAlchemy 2.1** (`db.py`): one engine (`pool_size=10`, `max_overflow=10`,
  `pool_timeout=10`, `pool_pre_ping`, psycopg `connect_timeout=5`), sessions with
  `expire_on_commit=False` and `autoflush=False`. Requests get a session per request
  (`get_db`); background work uses `session_scope()` (commit on success, rollback on error).
* **Runtime topology** (`services/runtime.py`):
  * `job_queue`: `asyncio.Queue(maxsize=MAX_PENDING_IMPORTS)`. HTTP returns 429 when full.
  * `batch_queue`: `asyncio.Queue(maxsize=MAX_QUEUE_EVENTS // BATCH_SIZE)` holding `Batch`,
    `FinalizeImport` and `FinalizeReplay` items. Producers `await put()` (backpressure). HTTP
    returns 503 when `pending_events >= MAX_QUEUE_EVENTS`.
  * One **import worker** reads files in chunks of `BATCH_SIZE` rows in a thread.
  * One **pipeline worker** consumes `batch_queue` serially; each batch is one transaction in a
    thread. `OperationalError` is retried after 0.5, 1.5 and 4.0 s; after that, or on any other
    exception, the batch is dropped and the error recorded on the job/run (`_mark_batch_failed`).
  * One **replay task** at a time (guarded by an `asyncio.Lock`; 409 if one is running), with
    pause/resume via an `asyncio.Event`.
  * A **maintenance** loop (retention) every 300 s.
  * Each worker runs under `_supervise`, which restarts it after an unexpected exception with
    exponential back-off (1 s doubling to 30 s) and counts `restarts`.
  * On start and stop, `recover_interrupted` marks `queued`/`running` imports and
    `running`/`paused` replays as `interrupted`. Re-importing is safe because of fingerprints.
* **Single writer for detection state.** Because only the pipeline worker runs
  `process_batch`, batches never race each other. HTTP mutations run concurrently with it:
  `correlate_detection` locks candidate incidents with `SELECT ... FOR UPDATE` and increments
  `incident.version`; `PATCH /incidents/{id}` performs `UPDATE ... WHERE version = :expected`
  and returns 409 if the row changed. Rule updates use the same version precondition.
* **Outbox for live updates.** `publish()` writes a `stream_event` row inside the caller's
  transaction, so a notification is only visible after its data is committed. The SSE generator
  polls `stream_event WHERE id > position` (100 rows per poll; 1 s idle interval, 0.05 s while rows
  arrive), sends `: ping` comments every 15 s, re-validates the session every 60 s and ends with a
  `stream.unauthorized` message if it is no longer valid. Live clients are capped at
  `MAX_SSE_CLIENTS`: the handler answers 503 (`Retry-After: 10`) when the cap is already reached,
  and the generator decides admission again where the check and the increment of
  `runtime.sse_clients` run with no `await` between them, so concurrent opens cannot exceed the cap.
  A stream refused there receives `retry: 10000` and a `stream.busy` message and is closed.
* **Resync.** A reconnecting client sends `Last-Event-ID` (or `?cursor=`). If the cursor is
  older than the oldest retained row (`< min_id - 1`) or newer than the newest (`> max_id`), the
  server sends `stream.resync` with the current cursor and the client reloads its snapshots.
  Without a cursor the server sends `stream.hello` and starts at the newest row. There is no
  detection of ID gaps inside the retained range; see the note in
  [api.md](api.md#server-sent-events).
* **Rate limiters** are in-process sliding windows keyed by TCP peer address (they reset on
  restart and are not shared across processes): sign-in 5 per minute, imports (upload and local)
  10 per minute, and 240 per minute for incident `PATCH`, rule `PUT` and rule dry-run
  (`security.py`). Replay controls, purge and sign-out are not rate-limited; they still need the
  CSRF checks.

## 5. Authentication, session and CSRF

Single owner, no user accounts (`security.py`, `routers/session.py`).

1. **Access token.** `SENTINEL_ACCESS_TOKEN` (min 24 chars) if set. Otherwise, only when
   `APP_HOST` is loopback, a random token is generated at start-up and printed once to stderr;
   start-up fails on a non-loopback bind without a configured token. Only its SHA-256 is kept in
   memory (a generated token's plain text is held only until the start-up banner prints it);
   comparison uses `hmac.compare_digest`.
2. **Sign-in** `POST /api/v1/session {token}`: rate-limited (5/min per peer); failed attempts are
   audited (`session.login_failed`). On success a row is inserted in `analyst_session` holding
   SHA-256 hashes of a random session token and a random CSRF token, and two cookies are set:
   * `sentinel_session` - HttpOnly, SameSite=Strict, `Secure` when `COOKIE_SECURE=true`;
   * `sentinel_csrf` - readable by JS, SameSite=Strict, `Secure` when `COOKIE_SECURE=true`.
   Both expire after `SESSION_TTL_MINUTES` (default 480). The CSRF token is also returned in the body.
3. **Reads** depend on `SessionDep` (`require_session`): cookie looked up by hash; revoked or
   expired sessions get 401.
4. **Mutations** depend on `MutationDep` (`require_csrf`):
   * `Origin` header, if present, must be an exact `ALLOWED_ORIGINS` entry or be the request's
     own origin: same scheme, and `host:port` equal to the `Host` header (already validated against
     `ALLOWED_HOSTS` by `TrustedHostMiddleware`). Another port or scheme on the same host, or
     `null`, gets 403. A missing `Origin` is accepted; the CSRF token is still required;
   * `X-CSRF-Token` header must equal the `sentinel_csrf` cookie (double submit) **and** hash to
     the session's stored `csrf_hash` (403 otherwise).
5. **Sign-out** `DELETE /api/v1/session` sets `revoked=true` and clears cookies.

Other HTTP hardening (`main.py`, `security.py`): `TrustedHostMiddleware` (`ALLOWED_HOSTS`),
request body limit 64 KiB (upload path: `MAX_UPLOAD_MB` + 64 KiB, enforced on declared and
streamed length), CSP `default-src 'self'` with `frame-ancestors 'none'`, `X-Frame-Options: DENY`,
`nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP same-origin, `Cache-Control: no-store` on
`/api/` and `/health`, HSTS only when `COOKIE_SECURE`. Uvicorn runs with `proxy_headers=False`,
so `X-Forwarded-*` is ignored. Swagger/ReDoc UIs are disabled; the schema is served at
`/api/openapi.json`.

## 6. Configuration

Environment variables (case-insensitive; also read from `.env`), from `config.py`:

| Variable | Default | Bounds / notes |
| --- | --- | --- |
| `APP_ENV` | `development` | `development`, `demo`, `test`, `production`. Reported only; no behaviour depends on it. |
| `APP_HOST` | `127.0.0.1` | Non-loopback requires `SENTINEL_ACCESS_TOKEN`. |
| `APP_PORT` | `8740` | 1-65535 |
| `DATABASE_URL` | `postgresql+psycopg://sentinel_app:change-me@127.0.0.1:5433/sentinel` | Runtime (least-privilege) connection. |
| `MIGRATION_DATABASE_URL` | unset | Owner connection used by `cli migrate`; falls back to `DATABASE_URL`. In the image, `CMD` migrates before serving only when it is set. Compose gives it to the `migrate` service only. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `DEMO_MODE` | `true` | When `false`, `POST /api/v1/replay/start` is refused with 403. Also reported by `/api/v1/system`. The CLI `seed` command does not check it. |
| `DATA_DIR` | `./data` | Holds `uploads/` and (by default) `imports/`. |
| `LOCAL_IMPORTS_DIR` | unset -> `DATA_DIR/imports` | Directory offered for local imports (read-only use). Created at start only when unset. |
| `RETENTION_DAYS` | `30` | 1-3650 |
| `SENTINEL_ACCESS_TOKEN` | unset | Secret, min 24 chars; generated per run on loopback if unset. Also keys report pseudonyms, so changing it changes them. |
| `SESSION_TTL_MINUTES` | `480` | 5-10080 |
| `COOKIE_SECURE` | `false` | Also enables HSTS. |
| `ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | CSV; Host header allow-list. A mutation's `Origin` must match the validated `Host` (scheme, host and port). |
| `ALLOWED_ORIGINS` | empty | CSV of exact origins additionally accepted for mutations. |
| `MAX_UPLOAD_MB` | `25` | 1-25 |
| `MAX_ROWS_PER_IMPORT` | `200000` | 1-1,000,000 |
| `MAX_LINE_BYTES` | `65536` | 1024-1,048,576 |
| `BATCH_SIZE` | `500` | 1-500 |
| `MAX_QUEUE_EVENTS` | `10000` | 500-100,000 |
| `MAX_PENDING_IMPORTS` | `4` | 1-32 |
| `MAX_STORED_EVENTS` | `2000000` | >= 1000; imports and replay starts refused with 503 at or above it. |
| `MAX_SSE_CLIENTS` | `16` | 1-256 |
| `BUILD_SHA` | `dev` | Reported by health endpoints. |

Compose-only variables: `POSTGRES_PASSWORD`, `SENTINEL_APP_DB_PASSWORD`, `DB_PORT` (default
5433). Dashboard dev server: `SENTINEL_API` (proxy target, default `http://127.0.0.1:8740`). The
`/api` proxy keeps `changeOrigin: false`, so the forwarded `Host` (`127.0.0.1:5173`) matches the
browser's `Origin` and mutations pass the same-origin check (`apps/dashboard/vite.config.ts`).
`scripts/setup_env.py` creates `.env` with random secrets.

## 7. Deployment

`docker-compose.yml` defines three services: `db`, a one-shot `migrate` and the long-running `app`.
The two that publish ports (`db`, `app`) bind them to `127.0.0.1` only.

* **db**: `postgres:16-alpine`, `127.0.0.1:${DB_PORT:-5433}:5432`, volume `pgdata`,
  `no-new-privileges`. `POSTGRES_USER=sentinel_owner` owns the schema. On first start
  `docker/postgres/initdb/10-roles.sh` creates `sentinel_app` (LOGIN, NOSUPERUSER, NOCREATEDB,
  NOCREATEROLE, NOINHERIT), creates `sentinel_test`, revokes `CREATE` on `public` from `PUBLIC`
  and sets default privileges so tables created by the owner grant `SELECT/INSERT/UPDATE/DELETE`
  to `sentinel_app`.
* **migrate**: builds the image from the multi-stage `Dockerfile` (`build: .`, tagged
  `sentinel:1.0.0`; Node 26 builds the dashboard, Python 3.15-slim is the runtime),
  `restart: "no"`, started once `db` is healthy. It
  runs `python -m sentinel_api.cli migrate` with `MIGRATION_DATABASE_URL` (the owner role) and
  exits. It has the same container hardening as `app` and publishes no ports.
* **app**: runs the same `sentinel:1.0.0` image. It starts only after `migrate` has exited successfully
  (`condition: service_completed_successfully`) and receives only `DATABASE_URL` (`sentinel_app`),
  never `MIGRATION_DATABASE_URL`. Runs as system user `sentinel` (uid 10001), `read_only: true`
  root filesystem, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges`, volume `appdata` at
  `/data`, and `./fixtures/imports` mounted read-only as `LOCAL_IMPORTS_DIR`. Published on
  `127.0.0.1:${APP_PORT:-8740}`; inside the container it binds `0.0.0.0`, which is allowed because
  `SENTINEL_ACCESS_TOKEN` is required by compose. Compose also sets `ALLOWED_HOSTS=127.0.0.1,localhost`
  (no `[::1]`) and defaults `APP_ENV` to `demo`.
* **Start-up**: the image `CMD` runs `python -m sentinel_api.cli migrate` first only if
  `MIGRATION_DATABASE_URL` is set, then `python -m sentinel_api.main` (with `DATABASE_URL`,
  `sentinel_app`). Under Compose the variable is unset in `app`, so it only serves.
  The migration grants table privileges to `sentinel_app` and revokes `UPDATE/DELETE/TRUNCATE`
  on `audit_log`, `UPDATE/TRUNCATE` on `incident_action` and `event`, and everything except
  `SELECT` on `alembic_version`. Triggers additionally block `UPDATE` on `event` and
  `incident_action` and `UPDATE/DELETE` on `audit_log` for every role.
* **Health**: Docker `HEALTHCHECK` calls `GET /health` every 15 s; `GET /health/ready` checks the
  database (`SELECT 1`, 5 s timeout) and worker state and answers 503 when either is degraded.

Note: `sentinel_owner` is the postgres image's `POSTGRES_USER`, which is a superuser. Keeping it
out of the serving container is what protects the append-only triggers. A standalone
`docker run` of the image with `MIGRATION_DATABASE_URL` set migrates in the serving container,
which then holds the owner credentials (threat model R3).

Local (non-Docker) run: see `CLAUDE.md` / `README.md` (`docker compose up -d db`,
`python -m sentinel_api.cli migrate`, `python -m sentinel_api.main`).

## 8. Frontend structure

`apps/dashboard/src/`:

* **Entry / routing** - `main.tsx` mounts `<BrowserRouter><App/>` under `StrictMode`.
  `App.tsx` wraps everything in `ToastProvider` and `AuthProvider`; `Gate` shows `LoginPage` until
  `GET /api/v1/session` succeeds. Authenticated routes (inside `AppShell` and an error boundary):
  `/` Overview, `/events`, `/detections`, `/incidents`, `/incidents/:id`, `/rules`, `/data`
  (data sources, replay, imports, purge), `/reports`, `/system`, `*` NotFound. All pages except
  Overview and Login are lazy-loaded. The server returns `index.html` for unknown non-API paths.
* **Data layer** - `api/client.ts`: a typed `api` object over a single `request()` helper that
  uses `credentials: 'same-origin'`, adds `X-CSRF-Token` (read from the `sentinel_csrf` cookie)
  to non-GET requests, parses the error envelope into `ApiError(status, message, fields,
  correlationId)` and dispatches `sentinel:unauthorized` on 401. `api/types.ts` mirrors the
  response schemas. `hooks/useApi.ts` runs a fetcher with an `AbortController` per dependency
  change, keeps stale data visible on reload and exposes `reload`/`setData`.
* **Live refresh** - `hooks/useLiveStream.ts`: one `EventSource('/api/v1/stream')` per app,
  shared through `LiveStreamContext`. It reconnects after 5 s if the browser gives up, treats
  `stream.unauthorized` as sign-out, and shows the stream as offline on `stream.busy` (the
  browser retries after the server's 10 s `retry`). `useLiveRefresh(types, reload, throttleMs)` re-fetches
  a page snapshot (throttled) when a matching event type or `stream.resync` arrives; pushed
  payloads are not used as the source of truth. The incident detail page instead shows a
  "changed elsewhere" banner when `incident.updated` carries a newer version, rather than
  swapping content under the analyst.
* **Events filters** - `pages/Events.tsx` keeps every filter in the URL query (`kind`, `actor`,
  `asset`, `ip` for source IP, `origin`, `source` for a single source, `range`, `q`). `range` is
  `15m`, `1h`, `24h` or `7d` and is turned into `since` when the query runs, so a reload moves the
  window forward; `source` is sent as `source_id`.
* **Rendering rules** - untrusted strings are rendered as text (no `dangerouslySetInnerHTML`);
  charts (`components/charts.tsx`, Recharts) have table alternatives.
* **Tests** - Vitest + Testing Library (`*.test.ts(x)`), Playwright end-to-end, security and
  accessibility (axe) specs in `apps/dashboard/e2e/`.

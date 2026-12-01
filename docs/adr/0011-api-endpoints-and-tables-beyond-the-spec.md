# ADR 0011: API endpoints and database tables beyond the spec's minimum

Status: accepted (as implemented in `services/api/sentinel_api/routers/`,
`services/api/sentinel_api/models.py` and
`services/api/migrations/versions/0001_initial_schema.py`; records a difference listed in
`docs/specification-summary.md`)

## Context

Section 7 of the design specification lists ten endpoints and section 6 a "minimal logical
schema" of eight tables. Other parts of the spec ask for things those lists do not cover: an
authenticated local session, replay pause and reset, permitted local files with reject reasons,
rule revision history and dry-run, report export, health endpoints with worker status and queue
depth, audited purge, reconnectable SSE, and auditable evidence for every step.

## Decision

All ten endpoints in the spec's table are implemented with the paths it gives. The API also has:

| Area | Endpoints |
| --- | --- |
| Session (`routers/session.py`) | `POST /api/v1/session` (sign in), `GET /api/v1/session`, `DELETE /api/v1/session` (sign out) |
| Sources and imports (`routers/ingest.py`) | `POST /api/v1/sources/import-local`, `GET /api/v1/sources/local-files`, `GET /api/v1/sources/imports`, `GET /api/v1/sources/imports/{job_id}`, `GET /api/v1/sources` |
| Replay (`routers/ingest.py`) | `GET /api/v1/replay` (status and scenarios), `POST /api/v1/replay/pause`, `POST /api/v1/replay/resume` |
| Purge (`routers/ingest.py`) | `POST /api/v1/data/purge` |
| Analysis (`routers/analysis.py`) | `GET /api/v1/events/{id}`, `GET /api/v1/detections`, `GET /api/v1/detections/{id}`, `GET /api/v1/incidents/{id}/report`, `GET /api/v1/rules/{id}`, `POST /api/v1/rules/{id}/dry-run` |
| System (`routers/system.py`) | `GET /api/v1/stats/overview`, `GET /api/v1/system`, `GET /api/v1/audit`, and the unversioned `GET /health` and `GET /health/ready` |

The OpenAPI schema is served at `/api/openapi.json` and checked in as `docs/openapi.json`; CI
fails if the checked-in copy differs from a fresh export (`.github/workflows/ci.yml`).

The schema adds seven tables to the spec's eight:

| Table | Purpose |
| --- | --- |
| `rule_revision` | One row per rule version (`changed_by`, `note`) |
| `import_job` | One file import with its counters, SHA-256 and status |
| `import_reject` | Rejected rows of an import (line, field, reason, printable excerpt) |
| `replay_run` | One synthetic replay (scenario, seed, speed, status) |
| `audit_log` | System audit trail, append-only |
| `stream_event` | Outbox for Server-Sent Events (see ADR 0002) |
| `analyst_session` | Server-side sessions (see ADR 0003) |

The spec's tables also carry extra columns, for example `is_demo` on `source`, `event`,
`detection` and `incident`; `raw_json`, `raw_hash` and `schema_version` on `event`; `resolution`,
`risk_score`, `score_json` and `version` on `incident`; and `from_status`, `to_status`,
`details_json` and `correlation_id` on `incident_action`. See
[architecture.md](../architecture.md#3-data-model) for the full model.

## Consequences

* The spec's endpoint table is a subset of the API, so [api.md](../api.md) and
  `docs/openapi.json`, not the spec, are the reference for the HTTP surface.
* More endpoints to protect. Every `/api/v1/*` route except `POST /api/v1/session` needs a
  session, and every state-changing route needs the CSRF checks (`MutationDep`); the health
  endpoints and the OpenAPI schema need no session.
* More tables to migrate and to cover in retention and purge. `audit_log` is never purged, by
  design.
* Each addition supports something the spec asks for elsewhere (see Context); none adds a
  capability outside the spec's scope, such as outbound integrations or host access.

## Alternatives considered

* **Keep strictly to the spec's ten endpoints and eight tables**: would leave sign-in, replay
  pause and resume, rule history, dry-run, report export, health and audit without an API, or
  push their state into tables with unrelated meaning.
* **Put sessions, the outbox or the audit trail outside PostgreSQL**: see ADR 0002 and ADR 0003
  for why they stay in the database.

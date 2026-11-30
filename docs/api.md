# SENTINEL HTTP API

Base URL: `http://127.0.0.1:8740` (default). All JSON endpoints are under `/api/v1`, except the
health checks. Routers: `services/api/sentinel_api/routers/`; request/response models:
`services/api/sentinel_api/schemas.py`.

The complete machine-readable schema is [`docs/openapi.json`](openapi.json), generated with:

```
python -m sentinel_api.cli export-openapi docs/openapi.json
```

The running server also serves it at `GET /api/openapi.json` (no authentication). Swagger UI and
ReDoc are disabled.

## Conventions

### Authentication levels

| Level | Dependency | Requirement |
| --- | --- | --- |
| none | - | Public. |
| session | `SessionDep` | Valid `sentinel_session` cookie (not expired, not revoked); otherwise 401. |
| session + CSRF | `MutationDep` | Session, plus `X-CSRF-Token` header equal to the `sentinel_csrf` cookie and matching the session's stored hash; otherwise 403. If an `Origin` header is present it must be an exact `ALLOWED_ORIGINS` entry or the request's own origin (same scheme, and `host:port` equal to the `Host` header); another port, another scheme or `null` gets 403. |

See [architecture.md](architecture.md#5-authentication-session-and-csrf) for the flow.

### Request rules

* Request bodies use `extra="forbid"`: unknown fields are rejected (400). Strings are stripped.
* Timestamps in query parameters (`since`, `until`) must include a timezone offset (400 otherwise).
* Request bodies are limited to 64 KiB, except `POST /api/v1/sources/import`
  (`MAX_UPLOAD_MB` + 64 KiB). Oversized bodies get 413.
* The `Host` header must be in `ALLOWED_HOSTS` (Starlette returns a plain-text 400 otherwise).
* A client may send `X-Request-ID` (8-64 chars of `[A-Za-z0-9-]`); it is used as the correlation
  ID. Every response carries `X-Correlation-ID`.

### Error envelope

`services/api/sentinel_api/errors.py`:

```json
{
  "error": {
    "status": 409,
    "message": "This incident changed since you loaded it. Reload to see the latest state.",
    "correlation_id": "4f0c...",
    "fields": [{"field": "status", "message": "..."}],
    "current_version": 7
  }
}
```

* `fields` is present only for field-level problems. Validation errors (`RequestValidationError`)
  become **400** `"Malformed request."` with up to 50 `fields`; offending input is never echoed.
* Some errors add extra keys (e.g. `current_version` on version conflicts).
* Unhandled exceptions return 500 with a generic message and the correlation ID; details go
  only to the server log.
* Responses produced by the body-size middleware (400 invalid `Content-Length`, 413) use
  `{"error": {"status", "message"}}` without `correlation_id`.
* Unknown `/api/...` paths return 404 `"Endpoint not found."`.
* 429 and some 503 responses include `Retry-After`.

### Rate limits

In-memory sliding windows keyed by TCP peer address (`security.py`); `X-Forwarded-For` is ignored.
Exceeding a limit returns 429 with `Retry-After`.

| Limiter | Limit | Applied to |
| --- | --- | --- |
| `login_limiter` | 5 requests / 60 s | `POST /api/v1/session` |
| `import_limiter` | 10 requests / 60 s | `POST /api/v1/sources/import`, `POST /api/v1/sources/import-local` |
| `mutation_limiter` | 240 requests / 60 s | `PATCH /api/v1/incidents/{id}`, `PUT /api/v1/rules/{id}`, `POST /api/v1/rules/{id}/dry-run` |

Other mutations (replay control, purge, sign-out) have no rate limiter. Separate capacity checks:
import queue full -> 429; pipeline saturated (`pending events >= MAX_QUEUE_EVENTS`) -> 503;
stored events `>= MAX_STORED_EVENTS` (imports and replay start) -> 503; SSE clients
`>= MAX_SSE_CLIENTS` -> 503 (or, if concurrent opens race past that check, a `stream.busy` message;
see [Server-Sent Events](#server-sent-events)).

## Routes

### Health and system (`routers/system.py`)

| Method | Path | Auth | Purpose and response | Notable errors |
| --- | --- | --- | --- | --- |
| GET | `/health` | none | Liveness. `{status: "ok", version, build_sha}` | - |
| GET | `/health/ready` | none | Readiness: DB ping (5 s timeout) and worker status. `{status: "ready"\|"degraded", version, build_sha, checks: {database, worker}, queue_depth_events, uptime_seconds}` | 503 when degraded |
| GET | `/api/v1/stats/overview` | session | Dashboard aggregates. Query `range` = `1h` (1-min buckets), `24h` (30-min), `7d` (6-h); default `1h`. Returns `totals`, `active_incidents_by_severity`, `incidents_by_status`, `detections_by_severity`, `detections_by_rule`, `series`, `recent_incidents`, `recent_detections`, `ingestion`, runtime info | 401 |
| GET | `/api/v1/system` | session | Effective non-secret configuration: version, bind/loopback, `demo_mode` (when false, replay start is refused), `retention_days`, `limits`, `auth` (mode, whether the token was generated), `runtime` (worker status, queue depth, counters, SSE clients), `privacy` flags | 401 |
| GET | `/api/v1/audit` | session | Append-only audit log, newest first. Query `limit` 1-200 (50), `offset` 0-100000, `action` (exact match). `{items: [{id, created_at, actor, action, target_type, target_id, details, correlation_id}], total}` | 401 |
| GET | `/api/v1/stream` | session | Server-Sent Events, see [below](#server-sent-events). Query `cursor` (int >= 0) or header `Last-Event-ID` | 401, 503 too many clients (`Retry-After: 10`) |

### Session (`routers/session.py`)

| Method | Path | Auth | Purpose and response | Notable errors |
| --- | --- | --- | --- | --- |
| POST | `/api/v1/session` | none (login limiter) | Body `{token}` (1-512 chars). Creates a server-side session, sets `sentinel_session` (HttpOnly) and `sentinel_csrf` cookies (SameSite=Strict). Returns `{authenticated, actor: "owner", expires_at, csrf_token}`. Failed attempts are audited | 401 invalid token, 429 |
| GET | `/api/v1/session` | session | Current session `{authenticated, actor, expires_at, csrf_token: null}` | 401 |
| DELETE | `/api/v1/session` | session + CSRF | Revokes the session and clears cookies. 204 | 401, 403 |

### Data sources, imports, replay, purge (`routers/ingest.py`)

| Method | Path | Auth | Purpose and response | Notable errors |
| --- | --- | --- | --- | --- |
| POST | `/api/v1/sources/import` | session + CSRF (import limiter) | Multipart upload: `file` (`.jsonl`, `.ndjson`, `.csv`) and `consent=true`. Content is sniffed (no binary signatures, NUL bytes, markup; UTF-8; JSONL first line must be an object; CSV header must contain `kind` and a time column). File is streamed to disk and hashed. **202** `{import_job_id, status: "queued"}` | 400 missing file, 413 too large, 422 consent/type/content, 429 queue full or rate limit, 503 saturated or storage limit |
| GET | `/api/v1/sources/local-files` | session | Files directly inside `LOCAL_IMPORTS_DIR` with an allowed extension: `[{filename, size_bytes, file_format}]` | 401 |
| POST | `/api/v1/sources/import-local` | session + CSRF (import limiter) | Body `{filename, consent: true}`. Name must be a bare file name resolving inside the import directory. **202** `{import_job_id, status}` | 400 consent false (validation), 403 path outside directory, 404 not found, 413, 422, 429, 503 |
| GET | `/api/v1/sources/imports` | session | Import history, newest first. Query `limit` (clamped to 1-200, default 50). `[ImportJobOut]`: `id, source_id, origin, filename, file_format, size_bytes, sha256, status, rows_total, accepted, duplicates, rejected, error, created_at, started_at, finished_at` | 401 |
| GET | `/api/v1/sources/imports/{job_id}` | session | Job plus up to 200 rejected rows `{..., rejects: [{line_no, field, reason, excerpt}], rejects_truncated}` | 404 |
| GET | `/api/v1/sources` | session | Up to 200 sources with `event_count`: `[{id, kind, label, authorised, is_demo, created_at, event_count}]` | 401 |
| GET | `/api/v1/replay` | session | `{current: ReplayOut\|null, recent: [ReplayOut] (10), scenarios: [{id, title, description, duration_minutes}]}`; `ReplayOut` = `replay_id, status, scenario, seed, speed, events_total, events_emitted, started_at, finished_at, error` | 401 |
| POST | `/api/v1/replay/start` | session + CSRF | Body `{scenario: "full-demo"\|"credential-attack"\|"process-burst"\|"baseline" = "full-demo", seed: 0..2^31-1 = 42, speed: 0.1..100 = 2.0}`. **202** `{replay_id, status: "running"}` | 403 `DEMO_MODE=false`, 409 replay already running, 503 saturated or storage limit (`MAX_STORED_EVENTS`) |
| POST | `/api/v1/replay/stop` | session + CSRF | **202** `{replay_id, status: "stopped"}` | 409 no replay running |
| POST | `/api/v1/replay/pause` | session + CSRF | **202** `{replay_id, status: "paused"}` | 409 |
| POST | `/api/v1/replay/resume` | session + CSRF | **202** `{replay_id, status: "running"}` | 409 |
| POST | `/api/v1/data/purge` | session + CSRF | Body `{scope: "demo"\|"imported"\|"all", confirm}`; `confirm` must equal `PURGE <SCOPE>` (e.g. `PURGE DEMO`). Permanently deletes incidents, detections, events, jobs/runs and unused sources in scope; audit log is kept. `{scope, events_deleted, detections_deleted, incidents_deleted, sources_deleted}` | 409 replay running (demo/all) or imports pending (imported/all), 422 wrong confirmation |

### Events, detections, incidents, reports (`routers/analysis.py`)

| Method | Path | Auth | Purpose and response | Notable errors |
| --- | --- | --- | --- | --- |
| GET | `/api/v1/events` | session | Keyset-paginated, newest first. Query `limit` 1-200 (50), `cursor` (opaque, <= 200 chars), `kind`, `actor`, `asset` (case-folded exact), `ip`, `source_id`, `origin` (`demo`\|`imported`), `since`, `until`, `q` (substring on actor/asset/IP, max 128). `{items: [EventOut], next_cursor}`; `EventOut` = `id, source_id, source_label, is_demo, event_time, received_at, kind, actor, asset, ip, data, schema_version, fingerprint, raw_hash` | 400 unknown kind, naive timestamp, `since > until`, invalid cursor |
| GET | `/api/v1/events/{event_id}` | session | `EventOut` + `raw` (redacted original record) + `detection_ids` | 404 |
| GET | `/api/v1/detections` | session | Newest `window_end` first. Query `limit` 1-200 (50), `offset` 0-100000, `rule_id`, `severity`. `{items: [DetectionOut], total}`; `DetectionOut` = `id, rule_id, rule_version, rule_name, severity, score, confidence, title, description, explanation, score_breakdown, actor, asset, ip, window_start, window_end, detected_at, is_demo, evidence_count, incident_id` | 400 |
| GET | `/api/v1/detections/{detection_id}` | session | `DetectionOut` + `evidence: [EventOut]` | 404 |
| GET | `/api/v1/incidents` | session | Query `status` (repeatable), `severity` (repeatable), `assignee`, `q` (title, or actor/asset/IP of member detections), `origin`, `since`, `until`, `sort` = `severity` (default) \| `recent` \| `risk`, `limit` 1-100 (25), `offset`. `{items: [IncidentSummary], total, limit, offset}`; summary = `id, title, severity, status, assignee, resolution, risk_score, first_seen, last_seen, created_at, updated_at, version, is_demo, detection_count, event_count, rule_ids, actors, assets` | 400 |
| GET | `/api/v1/incidents/{incident_id}` | session | Summary + `score_breakdown`, `detections` (with evidence), `actions`, `timeline` (events, detections, actions sorted by time), `allowed_transitions`, `ips` | 404 |
| PATCH | `/api/v1/incidents/{incident_id}` | session + CSRF (mutation limiter) | Body `{version (required), status?, assignee?, note? (<= 4000), resolution?}`. Status changes must follow the state machine; `resolved` needs `resolution` and `note`; `reopened` needs `note`; assignee is NFKC-normalised, case-folded, `[a-z0-9][a-z0-9._@-]{0,63}`, empty string unassigns; a resolved incident must be reopened before reassigning. Writes `incident_action` and `audit_log`. Returns `IncidentDetail` | 400 nothing to change, 404, 409 version mismatch (`current_version`), 422 transition/resolution/note rules |
| GET | `/api/v1/incidents/{incident_id}/report` | session | Download report. Query `format` = `md` (default, `text/markdown`) \| `json`; `mask` = `true` (default) \| `false`. `Content-Disposition: attachment; filename="sentinel-incident-<id8>.<ext>"`. Writes an `audit_log` `report.exported` row | 404 |

Masked reports replace actor, asset and assignee values with pseudonyms (`ab***#1a2b3c`), IPv4
with `a.b.c.x` and IPv6 with the /48 network, replace titles and rationales, drop free-text event
data and non-numeric observations, and omit notes. The 6 hex digits come from SHA-256 over a
per-install secret salt (`AccessToken.mask_salt`, derived from the owner token's hash) and the
value, so they cannot be reproduced by hashing guessed names. Pseudonyms are stable while the
owner token stays the same; rotating `SENTINEL_ACCESS_TOKEN`, or restarting with a token generated
at start-up, changes them. All interpolated Markdown values are escaped,
every `://` becomes `[:]//` (with `http`/`https` turned into `hxxp`/`hxxps`) and every `www.`
becomes `www[.]` (`services/reports.py`).

### Rules

| Method | Path | Auth | Purpose and response | Notable errors |
| --- | --- | --- | --- | --- |
| GET | `/api/v1/rules` | session | `[RuleOut]` = `id, name, description, version, enabled, severity, default_severity, config, params: [{name, kind, default, minimum, maximum, unit, description}], attack_reference, entity, updated_at, detection_count` | 401 |
| GET | `/api/v1/rules/{rule_id}` | session | `RuleOut` + `revisions: [{version, enabled, severity, config, changed_by, note, created_at}]` (newest first) | 404 |
| PUT | `/api/v1/rules/{rule_id}` | session + CSRF (mutation limiter) | Body `{version (required), enabled?, severity?, config? (partial map of param -> int/float/bool), note? (<= 500)}`. Creates a new revision. Returns `RuleDetail` | 400 nothing to change, 404, 409 version mismatch (`current_version`), 422 invalid threshold (`fields: [{field: "config.<name>"}]`) |
| POST | `/api/v1/rules/{rule_id}/dry-run` | session + CSRF (mutation limiter) | Body `{config?, severity?, sample: "scenario" (default) \| "recent", scenario = "full-demo", seed = 42}`. Evaluates without persisting. `{rule_id, sample, events_evaluated, detections: [{title, rationale, severity, score, evidence_count, window_start, window_end}], note}` | 404, 422 invalid threshold or aggregate rule (ST-R005) |

Rule semantics and parameter bounds: [detection-rules.md](detection-rules.md).

### Static dashboard

When `apps/dashboard/dist/index.html` exists, `/assets/*` is served from the build and any other
non-API `GET` path returns a top-level file from the build directory or falls back to
`index.html` (client-side routing).

## Server-Sent Events

`GET /api/v1/stream` (`routers/system.py`) returns `text/event-stream`. Every message uses the
default event name (no `event:` field), so clients read `onmessage` and switch on `type`.

Wire format:

```
retry: 3000

id: 1234
data: {"id": 1234, "type": "incident.updated", "occurred_at": "2026-11-30T10:00:00+00:00", "resource_id": "<uuid>", "payload": {...}}

: ping
```

Message types:

| Type | Source | `resource_id` | Payload |
| --- | --- | --- | --- |
| `stream.hello` | stream endpoint, on connect without cursor | null | `{cursor}` |
| `stream.resync` | stream endpoint, cursor outside retained range | null | `{reason, cursor}` |
| `stream.unauthorized` | stream endpoint, session no longer valid (checked every 60 s); stream then ends | - | `{}` (no `id`) |
| `stream.busy` | stream endpoint, connection cap reached when the stream starts; preceded by `retry: 10000` and the stream then ends, so the browser reconnects after 10 s | - | `{}` (no `id`) |
| `ingest.batch` | pipeline, every processed batch | import job, replay or source ID | `{accepted, duplicates, rejected, is_demo, import_job_id, replay_id}` |
| `import.status` | import queued/running/finished | import job ID | `{status, filename, ...counters when finished}` |
| `replay.status` | replay start/pause/resume/stop/finish | replay ID | `{status, scenario, total \| emitted}` |
| `detection.created` | pipeline | detection ID | `{rule_id, severity, score, title}` |
| `incident.created` / `incident.updated` | pipeline correlation, incident PATCH | incident ID | `{severity, status, title, risk_score, version}` |
| `rule.updated` | rule PUT | rule ID | `{version, enabled}` |
| `data.purged` | purge | scope | purge result counts |

Comments: `: ping` every 15 s; `: database unavailable` when a poll fails.

Cursor and resync semantics:

* The `id:` of each message is the `stream_event.id` (BIGINT identity). The browser resends the
  last one as `Last-Event-ID` on reconnect; clients may also pass `?cursor=`. The header wins.
* No cursor: `stream.hello` with the current newest ID; only newer rows are sent.
* Cursor `< oldest retained ID - 1` or `> newest ID`: `stream.resync`; the client should reload
  its snapshots. The dashboard's `useLiveRefresh` treats `stream.resync` as a refresh trigger for
  every subscriber.
* Otherwise rows with `id > cursor` are replayed in ID order, 100 per poll.
* Retention: rows older than 1 hour, or more than 5000 IDs behind the newest, are pruned by the
  maintenance loop (every 300 s).
* Rows are only visible after their transaction commits (outbox pattern). Identity values are
  allocated at insert time, not commit time, so a row from a slower concurrent transaction can
  commit with a lower ID than one already delivered; the stream does not detect such gaps. Clients
  should treat events as refresh hints and re-read state from the REST endpoints, as the dashboard
  does.

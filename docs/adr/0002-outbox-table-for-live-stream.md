# ADR 0002: Outbox table polled for Server-Sent Events

Status: accepted (as implemented in `services/api/sentinel_api/services/audit.py`
`publish()`/`stream_since()`, `routers/system.py` `/api/v1/stream`, model `StreamEvent`)

## Context

The dashboard should update when new detections, incidents, imports or replays change state.
Notifications must never announce data that was rolled back, and a client that briefly
disconnects should be able to catch up. The deployment is a single app process plus PostgreSQL.

## Decision

* Every state change that should be visible live calls `publish(db, type, resource_id, payload)`,
  which inserts a `stream_event` row **in the caller's transaction** (transactional outbox).
* `GET /api/v1/stream` is an SSE endpoint that polls `stream_event WHERE id > cursor ORDER BY id
  LIMIT 100` (1 s when idle, 0.05 s while rows are flowing) and forwards rows with `id:` set to the
  row ID.
* Reconnecting browsers resume from `Last-Event-ID`. If the cursor is outside the retained
  range, the server sends `stream.resync`; without a cursor it sends `stream.hello`.
* Rows are pruned after 1 hour or beyond the newest 5000 IDs.
* Clients treat messages as hints and re-fetch snapshots from the REST API (`useLiveRefresh`).

## Consequences

* Notifications are consistent with committed state, with no extra infrastructure.
* Latency is up to about one poll interval; each connected client issues one small query per
  second. Live clients are capped by `MAX_SSE_CLIENTS` (default 16).
* Identity IDs are allocated at insert, not commit. A slower concurrent transaction can commit
  a lower ID after a higher one was delivered and be skipped. Because clients re-read state from
  the API on the next notification or resync, the impact is a delayed refresh rather than wrong
  data; it is not detected server-side.
* History is short-lived by design; long disconnections always resync.

## Alternatives considered

* **PostgreSQL `LISTEN/NOTIFY`**: lower latency, but notifications are not replayable after a
  disconnect and need a dedicated connection per listener or a fan-out task.
* **Message broker (Redis pub/sub, NATS, Kafka)**: an additional service to run and secure, and
  publishing would no longer be atomic with the database transaction without its own outbox.
* **WebSockets**: bidirectional transport is not needed; SSE works with cookies, reconnects
  automatically and passes the same CSP (`connect-src 'self'`).
* **Client polling of REST endpoints**: simpler, but every page would poll every endpoint.

# Known limitations

These limitations and trade-offs are known as of v1.0.0. Most were found in code and security
reviews and are deliberate for a single-owner local lab. The rest are recorded as future work.
Where a limitation has a security angle, the [security coverage matrix](security-coverage-matrix.md)
and the [threat model](threat-model.md) cover it in more detail.

## Scope

- **Single owner, no roles.** One access token grants full control. There are no read-only analysts,
  no per-user accounts and no RBAC. The `assignee` field is a label, not an identity.
- **Local lab, not a deployed service.**
  - It serves plain HTTP on loopback. `COOKIE_SECURE=true` and a TLS-terminating proxy would be
    needed beyond localhost, and that set-up has not been tested.
  - No trusted-proxy support. `X-Forwarded-*` headers are ignored by design.
- **No collectors or SIEM connectors.** Telemetry arrives only as JSONL or CSV imports or from the
  synthetic generator.
- **The detection rules are simple heuristics.** They exist to demonstrate explainable detection, not
  to provide coverage. ST-R003 evaluates simulated coordinates only by default, and SENTINEL performs
  no GeoIP lookups. ST-R005 ships disabled.

## Data handling

- **Evidence cap.** Each detection keeps at most 50 evidence event IDs (`MAX_EVIDENCE`), so a
  very large burst is summarised rather than listed in full.
- **`event_id` deduplication spans all imports.** An imported row that carries an `event_id` is
  fingerprinted by that ID. A later file reusing the same ID is counted as a duplicate and is not
  evaluated by the rules.
- **Replays deduplicate across runs.** Synthetic dedupe keys don't include the start time, so
  replaying a scenario and seed again adds nothing new until demo data is purged. This is how the
  idempotent replay works.
- **Masked reports.**
  - Pseudonyms keep the first one or two characters of a name and are keyed by a secret derived
    from the owner token. Rotating the token, or restarting with an auto-generated token, changes
    the pseudonyms.
  - Free-text event data and notes are omitted from masked exports.
- **Exporting a report is a `GET` that writes an audit row.** This is intentional, so every export is
  recorded. Because it changes nothing else, it isn't CSRF-protected.

## Live stream

- **Commit-order gaps.** Stream IDs are assigned at insert, not at commit. A slower concurrent
  transaction can commit a lower ID after a client has moved past it, and that client misses the
  message. Views reload their snapshot on the next event or refresh, and the stream resyncs only
  when the cursor leaves the retained history.
- **Revocation delay.** A revoked or expired session can keep an open stream for up to 60 seconds
  before the periodic recheck closes it.

## Operational

- **Per-process limits.** Rate limiters and the live-connection count are in memory. They reset on
  restart and assume a single API process. Replay controls, purge and sign-out have no rate limiter
  beyond the session and CSRF checks.
- **The database owner is a superuser** in the official Postgres image. Compose keeps the owner's
  credentials in a one-shot migration container, but a standalone `docker run` with
  `MIGRATION_DATABASE_URL` holds them for the container's lifetime.
- **Grant order outside Docker.** The migration grants privileges to `sentinel_app` only if that
  role already exists. Create the role first, using `docker/postgres/initdb/10-roles.sh` or the
  equivalent SQL.
- **Inconsistent status codes.** Missing import consent returns 422 for an upload but 400 for a
  local-file import.
- **A batch lost to a long database outage leaves its import "completed".** If the database stays
  unreachable through every retry, that batch is dropped. The import still finishes as
  `completed`, with the error "Database unavailable; batch not stored." and a lower accepted count.
  Re-importing the file fills the gap, because duplicates are ignored.
- **Reported queue depth can exceed the limit by one batch.** `queue_depth_events` also counts the
  batch the worker is processing, so it can read up to `MAX_QUEUE_EVENTS + BATCH_SIZE`. The queue
  itself never holds more than `MAX_QUEUE_EVENTS`.

## Supply chain

- Python requirements are pinned by version, not by hash, and CI has no Python vulnerability audit.
  It does run `npm audit` for production dependencies.
- The SBOM (`docs/sbom.cdx.json`) lists Python packages without licences, because requirements
  files do not record them. npm packages carry the licence from the lockfile.
- Base images and GitHub Actions are pinned by tag, not by digest or SHA. Dependabot watches all of
  them.

## Verification gaps

- **CI covers Linux only.** GitHub Actions runs on Ubuntu; its first run passed on 2026-12-01.
  Windows was verified only by running every suite locally; see [the README](../README.md#testing).
- **Untested failure paths.** There is no automated test for HTTP request smuggling (SENTINEL relies
  on uvicorn's h11 parser).
- **The database restart is simulated.** The tests kill the pipeline's own database connection
  mid-batch with `pg_terminate_backend`, and make every retry fail for the outage case. They never
  restart the Postgres container, because that would disrupt the shared test database.
- **The egress test sees only Python sockets.** libpq opens its own sockets, which go only to the
  configured database on loopback.
- **Automated accessibility checks are not an audit.** Axe runs on every page in both themes with
  the WCAG 2.2 AA rule set. No screen-reader or manual audit has been done.
- **Limited benchmarking.** Pipeline throughput has been measured on one laptop only, and the HTTP
  import path has not been benchmarked. See [benchmarking.md](benchmarking.md).
- **Bundle size.** The dashboard's main JavaScript chunk is about 759 KB minified (222 KB gzipped)
  because the charting library loads eagerly.

# SENTINEL threat model

Status: describes the code as of version 0.1.0 (`services/api/sentinel_api/config.py` `VERSION`).
First written at commit `157c5cc` (2026-12-01); controls and residual risks re-checked against the
code at commit `3ad888b` (2026-12-01).
Companion document: [`security-coverage-matrix.md`](security-coverage-matrix.md) maps attack classes to
controls and regression tests.

SENTINEL is a defensive, local-first detection and incident-triage lab. One owner runs it on their own
workstation. It ingests synthetic or imported telemetry, runs explainable rules, and lets the owner triage
incidents and export reports. This document covers what it protects, who could attack it, where trust
changes, the STRIDE threats at each boundary with the mitigation that is actually implemented, and the
risks that remain.

## 1. Assumptions

These assumptions are part of the security model. If one stops being true, the analysis below no
longer holds.

| # | Assumption | Where it is enforced or encoded |
| --- | --- | --- |
| A1 | **Single local owner.** There is exactly one principal (`OWNER = "owner"`). There are no roles, tenants or per-record ownership. | `services/api/sentinel_api/security.py` (`OWNER`, `AccessToken`) |
| A2 | **Binds to 127.0.0.1.** The default `APP_HOST` is `127.0.0.1`. Starting on a non-loopback address without `SENTINEL_ACCESS_TOKEN` raises `RuntimeError`. Docker Compose publishes ports on `127.0.0.1` only. | `config.py` (`app_host`, `is_loopback`); `security.py` `AccessToken.__init__`; `docker-compose.yml` `ports` |
| A3 | **Not internet-facing.** No TLS termination, WAF, CDN or shared cache is in scope. `COOKIE_SECURE` defaults to `false` because traffic stays on loopback HTTP. | `config.py` `cookie_secure`; `security.py` `SecurityHeadersMiddleware` (HSTS only when `cookie_secure`) |
| A4 | **No trusted proxy.** `X-Forwarded-*` headers are attacker-controlled and ignored. Uvicorn runs with `proxy_headers=False`, and rate limiting keys on the TCP peer. | `main.py` `run()`; `security.py` `client_key`, `RateLimiter` docstring |
| A5 | **Imported telemetry is hostile data**, even when the owner imports it on purpose. File contents are attacker-authored by assumption. | `services/api/sentinel_api/services/ingestion.py` module docstring; `services/detector/sentinel_detector/normalise.py` |
| A6 | **The host OS and the owner's browser are not compromised.** Malware running as the owner is out of scope. Other local processes and other websites open in the same browser are in scope. | — |
| A7 | **PostgreSQL is reached only by SENTINEL.** It is published on `127.0.0.1:5433`. The runtime uses the least-privilege `sentinel_app` role, and migrations use the owner role. | `docker-compose.yml`; `docker/postgres/initdb/10-roles.sh`; `services/api/migrations/versions/0001_initial_schema.py` |

## 2. Assets

| Asset | Why it matters | Primary location |
| --- | --- | --- |
| Owner access token | Grants full control of the instance. | Env var `SENTINEL_ACCESS_TOKEN`, or a token generated in memory at start-up and printed once to stderr (`main.py` `_banner`). Only its SHA-256 is kept (`security.py` `AccessToken`). |
| Session and CSRF tokens | These are bearer credentials for the browser session. | Cookies `sentinel_session` (HttpOnly) and `sentinel_csrf`. The DB keeps only SHA-256 hashes (`models.AnalystSession`). |
| Imported telemetry, including identifiers and IPs | It may contain personal data or secrets from the owner's environment. | `event` table (`data_json`, raw copy), `DATA_DIR/uploads` |
| Detections, incidents and triage notes | They must be integrity-protected so the analysis stays trustworthy. | `detection`, `incident`, `incident_action` |
| Audit trail | It provides non-repudiation of owner actions and must be append-only. | `audit_log` (trigger plus `REVOKE`) |
| Rule configuration and revisions | Tampering with it could silently disable detection. | `rule`, `rule_revision` |
| Exported reports | They leave the system and may be shared. | Markdown or JSON from `services/reports.py` |
| Database credentials | Owner credentials bypass least privilege. | `.env`; under Compose the owner URL is given only to the one-shot `migrate` container, and the long-running `app` container receives only the `sentinel_app` URL (`docker-compose.yml`) |
| Availability of the pipeline | Without it, triage cannot happen. | `services/runtime.py` queues and workers |

## 3. Actors

| Actor | Trust | Capability considered |
| --- | --- | --- |
| Owner / analyst | Trusted | Holds the access token. Can make mistakes, such as importing a malicious file or sharing an unmasked report. |
| Author of hostile telemetry | Untrusted | Controls every byte of an imported JSONL or CSV file: names, sizes, encodings and field values. Cannot call the API directly. |
| Malicious website in the owner's browser | Untrusted | Can make cross-site requests and attempt DNS rebinding against `127.0.0.1:8740`. Cannot read cross-origin responses. |
| Other local process or user on the same machine | Untrusted | Can open TCP connections to `127.0.0.1:8740` and `127.0.0.1:5433`, and can guess tokens. |
| Supply-chain attacker | Untrusted | Can compromise a PyPI or npm package, a base image or a CI action. |
| Network attacker on the LAN | Out of scope by A2 | Has no route while the service binds to loopback. |

## 4. Trust boundaries

| ID | Boundary | Crosses from, to |
| --- | --- | --- |
| TB1 | Browser to API | Browser (dashboard, or any other page the owner has open) to FastAPI over HTTP/1.1 |
| TB2 | API to PostgreSQL | Python process to database, as role `sentinel_app` (runtime) or the owner role (migrations) |
| TB3 | Imported files | Bytes of an uploaded or local-directory file into the parser and normaliser |
| TB4 | Synthetic generator | Seeded in-process generator records into the same normaliser and pipeline |
| TB5 | SSE stream | Outbox rows (`stream_event`) to a long-lived `text/event-stream` response in the browser |

### Data-flow diagram

```mermaid
flowchart LR
    owner(["Owner / analyst"])
    web(["Other websites in the owner's browser"])
    localproc(["Other local processes"])
    files[/"Telemetry file (hostile by assumption)"/]

    subgraph host["Owner workstation - loopback only"]
        browser["Browser: React dashboard (apps/dashboard)"]
        subgraph api["SENTINEL API process (uvicorn + FastAPI)"]
            mw["Middleware: correlation ID, TrustedHost, body size limit, security headers (main.py, security.py)"]
            auth["Auth: session cookie, CSRF token, Origin check, rate limits (security.py)"]
            routers["Routers: session, ingest, analysis, system"]
            parse["ingestion.py: extension allow-list, sniffing, JSONL/CSV parsers"]
            synth["sentinel_detector.synthetic: seeded generator"]
            det["sentinel_detector: normalise, rules, scoring, lifecycle"]
            runtime["runtime.py + pipeline.py: bounded queues, workers"]
            reports["reports.py: Markdown/JSON export"]
            sse["system.py: GET /api/v1/stream"]
        end
        disk[("DATA_DIR/uploads and LOCAL_IMPORTS_DIR")]
        db[("PostgreSQL 16 (sentinel_app role)")]
    end

    owner --> browser
    files -- "upload via dashboard" --> browser
    files -- "placed in imports dir" --> disk
    web -. "cross-site requests, DNS rebinding" .-> mw
    localproc -. "direct HTTP to 127.0.0.1:8740" .-> mw
    browser == "TB1: JSON / multipart over HTTP, session cookie, X-CSRF-Token" ==> mw
    mw --> auth --> routers
    routers -- "TB3: stream to uuid.part" --> disk
    disk == "TB3: untrusted bytes" ==> parse
    parse --> det
    synth == "TB4: generated records" ==> det
    det --> runtime
    runtime == "TB2: parameterised SQL, one transaction per batch" ==> db
    routers == "TB2: ORM / Core queries" ==> db
    routers --> reports
    db -- "stream_event outbox" --> sse
    sse == "TB5: text/event-stream" ==> browser
    reports -- "attachment download" --> browser
```

## 5. STRIDE analysis per boundary

Each mitigation names the file that implements it. The coverage matrix lists the regression tests.

### TB1: Browser to API

| STRIDE | Threat | Implemented mitigation | Limits |
| --- | --- | --- | --- |
| Spoofing | Guessing or brute-forcing the owner token | The token is at least 24 characters, or 32 random bytes when generated (`security.py` `AccessToken`, `MIN_TOKEN_LENGTH`). Comparison uses a constant-time hash (`hmac.compare_digest`). Login is limited to 5 attempts per minute per peer (`login_limiter`). Failures are audited (`routers/session.py` `login`). | All local processes share the `127.0.0.1` bucket, so a local process can lock the owner out of login for about a minute. |
| Spoofing | Session theft or fixation | Every login issues a fresh random session token. The session cookie is HttpOnly and SameSite=Strict. The DB stores only hashes, and sessions expire after `SESSION_TTL_MINUTES` (`security.py` `create_session`, `lookup_session`; `routers/session.py`). Logout revokes the server-side row. | `Secure` is off by default (A3). Expiry is absolute, with no idle timeout. |
| Spoofing | DNS rebinding from a malicious site | `TrustedHostMiddleware` admits only `ALLOWED_HOSTS` (`main.py` `create_app`). | Relies on the Host header, which browsers set from the URL. |
| Tampering | CSRF on state-changing endpoints | `MutationDep` / `require_csrf` requires a session, an `X-CSRF-Token` header that equals the `sentinel_csrf` cookie and hashes to `session.csrf_hash`, and an Origin check (`security.py` `_origin_allowed`): a present `Origin` must be an exact `ALLOWED_ORIGINS` entry, or match the request's scheme and its `Host` header (host and port), which `TrustedHostMiddleware` has already validated. Another local service on a different port or scheme, and the `null` origin, are refused. No CORS middleware is installed, so cross-origin requests with custom headers fail preflight. Cookies are SameSite=Strict. | A missing `Origin` header is accepted; the CSRF token is still required (see R1). |
| Tampering | Mass assignment and invalid state transitions | Request models use `extra="forbid"` (`schemas.py` `StrictModel`). `patch_incident` maps fields explicitly, checks transitions (`sentinel_detector.lifecycle.check_transition`) and requires an optimistic `version` (`services/workflow.py`). `update_rule` validates thresholds against declared parameters (`sentinel_detector.rules` `validate_config`). | — |
| Tampering | SQL injection through filters and search | SQLAlchemy expressions only. `LIKE` input is escaped (`services/queries.py`). The pagination cursor is decoded and type-checked (`decode_cursor`). Enum and length checks run at the router (`routers/analysis.py`). | — |
| Repudiation | Owner denies an action | Logins, failures, logouts, imports, replay start, pause, resume and stop, report exports, rule and incident updates, purges and retention runs are written to `audit_log` with a correlation ID (`services/audit.py`). The table is append-only (see TB2). | There is only one actor (`owner`), so the trail records *what*, not *which person*. |
| Information disclosure | Error and stack leakage, reflected input | Canonical error bodies. Unexpected errors return an opaque message and correlation ID, and validation errors never echo input (`errors.py` `_field_errors`, `_unexpected`). `server_header=False` (`main.py` `run`). Swagger UI is disabled. | `/api/openapi.json` is public. It contains no secrets. |
| Information disclosure | XSS stealing data, clickjacking, MIME sniffing | Strict CSP (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), plus `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP and CORP (`security.py` `SecurityHeadersMiddleware`). The UI renders untrusted strings as text only, enforced by ESLint `no-restricted-syntax` on `dangerouslySetInnerHTML` (`apps/dashboard/eslint.config.js`). API responses are `no-store`. | CSP allows `style-src 'unsafe-inline'`. |
| Information disclosure | Identifiers leak through reports | Exports are masked by default (`mask=True`). IPv4 addresses are truncated to `a.b.c.x` and IPv6 addresses to their /48 network (`lifecycle.mask_ip`). Actor, asset and assignee become pseudonyms keyed by a per-install secret salt (`security.py` `AccessToken.mask_salt`, an HMAC derived from the owner token's hash, passed as `build_report(..., salt=)` in `routers/analysis.py`), so names cannot be recovered by hashing guesses without that secret. Masked reports omit free text and non-numeric observations (`services/reports.py` `build_report`). Every export is audited. | An unmasked export contains raw identifiers by design. Pseudonyms keep the first one or two characters and only 6 hex digits of the hash, and they change when the owner token changes (see R13). |
| Denial of service | Large bodies, request floods | `BodySizeLimitMiddleware`: 64 KiB by default, `MAX_UPLOAD_MB` (default and maximum 25 MiB) + 64 KiB on the upload path, including chunked bodies (`security.py`). Per-peer rate limits: 10 imports per minute (upload and local import) and 240 per minute for incident `PATCH`, rule `PUT` and rule dry-run (`security.py` `import_limiter`, `mutation_limiter`). Uvicorn runs with `limit_concurrency=200`, `timeout_keep_alive=5` and `h11_max_incomplete_event_size=16 KiB` (`main.py` `run`). Pagination limits are bounded (`routers/*.py`). | The rate limiter is in memory and per process. Replay controls, purge and sign-out have no rate limit. Oversized chunked JSON gets 400 instead of 413 because FastAPI re-wraps the exception. It is still rejected. |
| Elevation of privilege | Reaching endpoints without a session | Every `/api/v1/*` route except `POST /api/v1/session` depends on `SessionDep` or `MutationDep`. Unknown `/api/*` paths return a JSON 404 (`main.py` `api_not_found`). The process refuses a non-loopback bind without a configured token (`AccessToken`). | The test list of protected routes is maintained by hand (see the matrix). |

### TB2: API to PostgreSQL

| STRIDE | Threat | Implemented mitigation | Limits |
| --- | --- | --- | --- |
| Spoofing | Another local process logs in to Postgres | Passwords are random, generated by `scripts/setup_env.py`. The port binds to `127.0.0.1` (`docker-compose.yml`). | A local process that can read `.env` has every credential. |
| Tampering | The runtime alters evidence or history | The runtime role `sentinel_app` is `NOSUPERUSER NOCREATEDB NOCREATEROLE` and lacks `CREATE` on `public` (`docker/postgres/initdb/10-roles.sh`). The migration revokes `UPDATE`, `DELETE` and `TRUNCATE` on `audit_log`, `UPDATE`/`TRUNCATE` on `incident_action` and `event`, and write access to `alembic_version`. `BEFORE UPDATE OR DELETE` triggers block mutation of `audit_log`, and `BEFORE UPDATE` triggers protect `incident_action` and `event` (`migrations/versions/0001_initial_schema.py`). Compose runs migrations in a separate one-shot `migrate` container, so the serving `app` container never holds the owner credentials. | The triggers stop the *owner* role's plain DML, but a superuser can `DISABLE TRIGGER`, and the owner is a superuser in the postgres image (R3). |
| Tampering | Lost updates or races | Optimistic `version` columns and guarded `UPDATE ... WHERE version = :v` on incidents and rules (`services/workflow.py`). Unique `fingerprint` constraints on events and detections (`models.py`). One transaction per pipeline batch (`services/pipeline.py`). | — |
| Repudiation | Audit rows removed | The append-only trigger plus `REVOKE` described above. | Owner or superuser access can still remove them. |
| Information disclosure | Credentials in logs | The JSON log formatter redacts `password=`, `token=`, `authorization` and similar patterns in messages and tracebacks (`observability.py` `redact`). The `/api/v1/system` view returns non-secret settings only (`routers/system.py`). | Redaction is pattern-based. |
| Denial of service | Table growth | `MAX_STORED_EVENTS` is checked before imports and replays (`routers/ingest.py` `_check_storage`). Retention maintenance prunes old rows (`services/runtime.py` `run_maintenance`). The outbox is pruned (`services/audit.py`). | `storage_used` counts rows exactly while the planner estimate `pg_class.reltuples` is below 100,000, and above that uses the estimate, which is approximate. |
| Elevation of privilege | Runtime performs DDL | The runtime role cannot create, alter or drop. The app never creates tables; Alembic, run as the owner, does (`cli.py migrate`, in the Compose `migrate` service). | See R3 for the standalone `docker run` case. |

### TB3: Imported files

| STRIDE | Threat | Implemented mitigation | Limits |
| --- | --- | --- | --- |
| Spoofing | Uploading a disguised binary, archive or markup file | Extension allow-list `.jsonl`, `.ndjson`, `.csv` (`ingestion.py` `detect_format`). `sniff_content` rejects magic numbers for zip, PDF, PE, ELF, gzip, PNG, JPEG, GIF, RAR and 7z, plus NUL bytes, invalid UTF-8 and a leading `<`. It also requires a JSON object (JSONL) or a `kind` and time header (CSV). | Only the first 8 KiB is sniffed. Later bytes are validated line by line instead. |
| Spoofing | Identity splitting with look-alike Unicode | NFKC, trim and case-fold on actor and asset. Length is checked after normalisation. Control and format characters, including bidi overrides, are rejected (`normalise.py` `normalise_identifier`). | Confusables that NFKC does not fold (for example Cyrillic `а`) remain distinct (R9). |
| Tampering | Path traversal through local import or the uploaded filename | `resolve_local_import` requires `filename == Path(filename).name`, resolves symlinks, and checks `candidate.parent == base`. Uploads are written as `{uuid}.part` with `open("xb")`. The client filename is used only as a sanitised label (`sanitise_filename`: NFKC, last path segment, safe character set, at most 200 characters) (`routers/ingest.py`, `ingestion.py`). | — |
| Tampering | Parser abuse (duplicate keys, NaN, deep nesting, wide CSV) | JSON rejects `NaN`/`Infinity` and duplicate keys, and catches `RecursionError`. CSV is parsed in `strict=True` mode with `field_size_limit`, at most 64 unique columns, and a column-count check (`ingestion.py`). Nested data allows depth 6, 100 keys, 100 list items and 2,048 characters per string, with a total of 16 KiB per record (`normalise.py` `sanitise_value`). Keys named `__proto__`, `constructor` and `prototype` are refused. | — |
| Tampering | Event suppression through deduplication | Fingerprints are deterministic, and duplicates are counted rather than silently merged. | For imported rows that carry `event_id`, the fingerprint covers only the source kind and `event_id`, so a file imported earlier can pre-empt later events with the same ID (R4). |
| Repudiation | "I never imported that" | `import.queued` is audited with filename, SHA-256, size and consent. An explicit consent flag is required (`routers/ingest.py`, `schemas.LocalImportRequest`). | — |
| Information disclosure | Secrets in telemetry stored or exported | Values under secret-looking keys are redacted (`password`, `token`, `apikey`, `cookie`, `session`, `otp` and more), along with inline `password=` and `Bearer` patterns, in both `data` and the stored raw copy (`normalise.py` `redact_string`, `_is_secret_key`). Reject excerpts are limited to 200 printable characters (`ingestion.py` `_excerpt`). | Pattern-based. Forms such as `password hunter2` are not caught (R10). |
| Denial of service | Huge files, lines or row counts; queue flooding | 25 MiB upload cap, enforced while streaming (`routers/ingest.py`). `MAX_LINE_BYTES`, with oversized lines skipped and reported. `MAX_ROWS_PER_IMPORT`. Bounded `job_queue` (`MAX_PENDING_IMPORTS`) and `batch_queue`. `ensure_capacity` returns 503, a full queue returns 429, and the import rate limit is 10 per minute (`services/runtime.py`, `security.py`). | — |
| Elevation of privilege | Content executes (XXE, deserialisation, formula injection) | No XML parser, no pickle or YAML, and no CSV export exist. Content is stored as JSON data and rendered as text. | — |

### TB4: Synthetic generator

| STRIDE | Threat | Implemented mitigation | Limits |
| --- | --- | --- | --- |
| Spoofing | Synthetic findings mistaken for real ones | With `DEMO_MODE=false`, `POST /api/v1/replay/start` is refused with 403, so an instance holding owner data does not mix in synthetic replays from the API (`routers/ingest.py` `replay_start`; tested by `test_replay_respects_demo_mode_and_storage_cap`). Every synthetic event, detection and incident carries `is_demo=True`. Reports state the `data_origin`. Generated IPs come from RFC 5737 documentation ranges and the identities are fabricated (`sentinel_detector/synthetic.py`; tested by the golden replay tests). | The owner-only CLI `seed` command does not check `DEMO_MODE`. |
| Tampering | Parameter abuse | `scenario` is a `Literal`, `seed` lies in [0, 2^31-1], and `speed` in [0.1, 100] (`schemas.ReplayStartRequest`). Generator records pass through the same `normalise_record` as imports. | — |
| Repudiation | Unclear provenance of a replay | `ReplayRun` rows store scenario, seed and speed. Replays are deterministic, so they can be reproduced. | — |
| Denial of service | Concurrent replays, storage growth | Only one replay runs at a time (409), with pause, resume and stop support and `ensure_capacity` back-pressure (`services/runtime.py`). Replay start is refused with 503 once `MAX_STORED_EVENTS` is reached (`routers/ingest.py` `_check_storage`). | The storage check runs at start only; one replay can still add its full scenario after the check. |
| Info disclosure / EoP | — | The generator performs no I/O, contacts no real hosts and sends no outbound traffic. | — |

### TB5: SSE stream

| STRIDE | Threat | Implemented mitigation | Limits |
| --- | --- | --- | --- |
| Spoofing | Unauthenticated subscription | `SessionDep` is required. The session is re-validated every `SESSION_RECHECK_SECONDS` (60 s), and the stream ends with `stream.unauthorized` (`routers/system.py` `stream`). | A revoked session can keep receiving events for up to 60 s (R5). |
| Tampering | Injecting SSE fields or extra events through data | Payloads are serialised with `json.dumps`, which escapes newlines, so data cannot add `event:` or `id:` lines. `Last-Event-ID` must be all digits and under 19 characters. `cursor` is at least 0. | — |
| Information disclosure | Stream content cached or leaked | `Cache-Control: no-store`. Payloads are summaries (IDs, status, severity, title, counts, import file names). The cookie is SameSite=Strict. | Incident and detection titles can contain identifiers. |
| Denial of service | Connection exhaustion | Concurrent streams are capped by `MAX_SSE_CLIENTS`. The handler returns 503 with `Retry-After: 10` in the common case, and the stream generator re-checks and increments the counter with no `await` in between, so concurrent opens cannot exceed the cap; a stream refused there gets `retry: 10000` plus a `stream.busy` message and is closed. Heartbeats and polling are bounded. | Only the handler's 503 path has an automated test. |
| Repudiation / EoP | — | The stream is read-only. | — |

## 6. Residual risks

These are known weaknesses or accepted limits in the current code. R1 to R5 were found while
writing the first version of this document; the fixes made on 2026-12-01 are recorded in the
Status column, together with what remains. IDs are kept stable so other documents can cite them.

| ID | Status | Risk | Location | Current mitigation / note |
| --- | --- | --- | --- | --- |
| R1 | Mostly fixed (`14457c6`) | Previously the Origin check compared only the hostname, so `http://localhost:<other port>` passed. It now requires the same scheme and `host:port` as the request's validated `Host` header, or an exact `ALLOWED_ORIGINS` entry. **Remaining:** a request without an `Origin` header still passes the Origin check. | `services/api/sentinel_api/security.py` `_origin_allowed` | The CSRF token (header equal to the cookie and to the session's stored hash) is required on every mutation, and the custom header forces a CORS preflight that SENTINEL never approves. Tests: `test_cross_origin_mutation_rejected` (other host, other port, other scheme, `null`), `test_same_origin_mutation_accepted`. |
| R2 | Fixed (`9c740d2`, plus `@` escaping) | Previously `\b`-anchored defanging missed URLs after `_` or a digit, and `ftp://`. Every `://` (any scheme) and every `www.` is now defanged. `@` is escaped too, so e-mail addresses and `mailto:`/`xmpp:` values cannot autolink. | `services/api/sentinel_api/services/reports.py` `md()` | No HTML or `javascript:` link can form (`<`, `>` and `[` are encoded or escaped). Masked reports pseudonymise actors and assets. Tests: `test_md_escaping` (`foo_https://`, `9http://`, `_www.`, `ftp://`, upper case, e-mail, `mailto:`, `xmpp:`). |
| R3 | Partly fixed (`7f7fc0c`) | Compose no longer gives the long-running app container `MIGRATION_DATABASE_URL`: a one-shot `migrate` service applies migrations with the owner role, and `app` starts only after it completes. **Remaining:** the owner `sentinel_owner` is the postgres image's `POSTGRES_USER` and therefore a superuser, which can disable the append-only triggers; and a standalone `docker run` that sets `MIGRATION_DATABASE_URL` migrates in the serving container, which then holds owner credentials. | `docker-compose.yml` (`migrate`, `app`); `Dockerfile` `CMD` | Containers are non-root, read-only, `cap_drop: ALL` and `no-new-privileges`. The Compose separation was checked by hand when the fix was made (no owner URL in the app container's environment); there is no automated test for it. |
| R4 | Open | For imported rows with `event_id`, the fingerprint is `v1/file_import/id/<event_id>`. It is global across all imported files, and `event.fingerprint` is unique. A file imported earlier can pre-empt later events with the same `event_id`, and those events are then counted as duplicates and never evaluated. | `services/detector/sentinel_detector/normalise.py` lines 305-306; `models.py` `Event.fingerprint` | Duplicates are counted in the import job, so the suppression is visible but easy to miss. Scoping the fingerprint to the source would change the deduplication semantics, so it needs a design decision. |
| R5 | Partly fixed (`432e7f0`) | The SSE client cap was a check-then-increment across an `await`; admission is now decided inside the stream generator with no `await` between check and increment, and refused streams get `stream.busy`. **Remaining:** a revoked session keeps streaming for up to 60 s; and because identity values are allocated at insert time, a slower concurrent transaction can commit a lower `stream_event.id` after a higher one has been delivered, so the stream can skip that row. | `services/api/sentinel_api/routers/system.py` `stream`; `SESSION_RECHECK_SECONDS` | Only an authenticated owner can open streams. Clients treat stream messages as refresh hints and re-read state over REST, as the dashboard does. `test_sse_connection_cap` covers the handler's 503 only, not the generator-level refusal. |
| R6 | Open | Oversized *chunked* JSON bodies are rejected with 400 rather than 413, because FastAPI wraps `BodyTooLarge` as "error parsing the body". | `security.py` `BodySizeLimitMiddleware`; FastAPI request-body handling | The body is still rejected. The status code is only cosmetic. No test sends a chunked over-limit body. |
| R7 | Open | Supply-chain controls are version pins only. `requirements.txt` has no `--hash` entries and `pip install` does not use `--require-hashes`. Base images (`node:26-alpine`, `python:3.15-slim`, `postgres:16-alpine`) and CI actions are pinned by tag, not digest or SHA. CI has no Python vulnerability audit. | `requirements.txt`; `Dockerfile` lines 6 and 14; `docker-compose.yml` `db.image`; `.github/workflows/ci.yml` | Dependabot is enabled for pip, npm, actions and docker. `npm ci` uses a lockfile. The Dockerfile uses `--ignore-scripts`. CI runs `npm audit --omit=dev --audit-level=high`. |
| R8 | Accepted | Any local process can reach the API and Postgres ports. The access token is the only API barrier, and the shared `127.0.0.1` rate-limit bucket lets a local process delay the owner's login. | A6 | Token entropy makes guessing impractical. |
| R9 | Accepted | Homoglyph confusables that NFKC leaves alone can still split one actor into several and evade per-actor thresholds. | `normalise.py` `normalise_identifier` | Documented limitation. |
| R10 | Accepted | Secret redaction is heuristic: keys plus `key=value` and `Bearer` patterns. | `normalise.py`, `observability.py` | Masked exports omit free text by default. |
| R11 | Accepted | A generated access token is printed to stderr, which may end up in terminal scrollback or captured logs. | `main.py` `_banner` | Only happens on loopback without a configured token. Setting `SENTINEL_ACCESS_TOKEN` avoids it. |
| R12 | Accepted | The session cookie is not `Secure` by default. | `config.py` `cookie_secure` | Acceptable on loopback HTTP (A3). Must be enabled if TLS is ever added. |
| R13 | Accepted (new, `1b7effe`) | Report pseudonyms are keyed by a salt derived from the owner token's hash. They are stable only while that token stays the same: rotating `SENTINEL_ACCESS_TOKEN`, or restarting an instance whose token is generated at start-up on loopback, changes every pseudonym, so reports exported before and after cannot be correlated by pseudonym. Pseudonyms also keep the first one or two characters and only 6 hex digits of the hash, so masking reduces exposure but is not anonymisation. | `security.py` `AccessToken.mask_salt`; `sentinel_detector/lifecycle.py` `mask_identifier`; `routers/analysis.py` `incident_report` | Before the fix a public constant salt let anyone recover names by hashing guesses. Test: `test_report_mask_salt_is_secret_and_per_install`. |

## 7. Explicitly out of scope

- Internet exposure, multi-user operation, SSO, and deployment behind a reverse proxy or CDN. These would
  invalidate A1 to A4 and need a new threat model, including trusted-proxy configuration, CORS policy, TLS
  and per-user authorisation.
- A compromised host OS, browser or Python interpreter.
- Real attack attribution. Findings are heuristics over synthetic or owner-supplied data.

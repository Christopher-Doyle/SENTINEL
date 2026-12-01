# SENTINEL design specification: summary

This is a paraphrased summary of the owner's design specification
("SENTINEL Technical Product Design Specification", version 1.0, implementation baseline, 20 pages).
The PDF is the source of truth. If this summary and the PDF disagree, the PDF wins.
Requirement IDs (ST-F01..ST-F09, ST-N01..ST-N03) are the spec's own and are stable.
Implementation status is tracked separately in [`REQUIREMENTS_TRACKER.md`](../REQUIREMENTS_TRACKER.md).

| Item | Value |
| --- | --- |
| Spec version | 1.0, "build-ready product and engineering specification" |
| Project window | 8 to 14 December 2026 (seven-day focused prototype) |
| Budget | No paid software or services; local-first development |
| Licence intention | MIT for original code; review dependency and model licences individually |
| Release target | Spec: P0 items are required before v1.0.0. Owner brief: the first public release is tagged **v0.1.0**. v1.0.0 followed once every spec requirement and release gate was verified |

## 1. Purpose and scope

SENTINEL takes in synthetic or authorised security telemetry, normalises it, detects
suspicious patterns with transparent rules, and gives an analyst a dependable incident view.
It is a defensive portfolio lab, not an attack platform.

The first release is a single-owner application. It needs a complete, testable core workflow,
a responsive interface, a reproducible demo and an honest list of operational limits. It must
run on a local development machine without any mandatory paid cloud service.

**Success criteria**

- Process a reproducible stream of simulated authentication and host events.
- Detect password guessing, impossible travel (simulated coordinates) and anomalous process
  bursts with rules that explain themselves.
- Keep false-positive noise down through thresholds and deduplication.
- Produce a complete incident report with timeline and evidence.

**Non-goals**

- Offensive scanning, credential testing, exploit development or covert collection.
- Claims of enterprise-grade detection coverage or certain threat attribution.
- Monitoring people without consent, or collecting sensitive production logs.
- Automatic host isolation or account disabling in v1.

**Personas:** a security analyst (investigates, pivots across evidence, closes incidents), a lab
operator (connects authorised log files, tunes rules) and a portfolio reviewer (replays
synthetic attack-like streams without touching real systems).

**Priorities:** P0 is required for the release; P1 is a planned enhancement that may be dropped
if it threatens the deadline. An acceptance criterion is behaviour someone outside the code can
verify, not a statement that code exists. Demo mode must never rely on undisclosed production data.

## 2. Requirements

| ID | Priority | Required behaviour (paraphrased) |
| --- | --- | --- |
| ST-F01 | P0 | Import JSONL and CSV logs and validate them against a versioned event schema. |
| ST-F02 | P0 | Generate safe, repeatable simulated logs from a fixed seed. |
| ST-F03 | P0 | Normalise, hash and deduplicate events. |
| ST-F04 | P0 | Run explainable rule detections with configurable thresholds. |
| ST-F05 | P0 | Group detections into incidents and preserve the evidence. |
| ST-F06 | P0 | Show a near-real-time monitoring dashboard with event filters. |
| ST-F07 | P0 | Let the analyst acknowledge, assign, resolve and reopen incidents. |
| ST-F08 | P0 | Export an incident report as Markdown or JSON. |
| ST-F09 | P1 | Optional statistical anomaly baseline for event volume. |
| ST-N01 | P0 | Default data is synthetic; access to live logs is opt-in and local only. |
| ST-N02 | P0 | Every detection stores its rule ID and version and the IDs of the matched evidence. |
| ST-N03 | P0 | Ingestion backpressure and retention controls prevent the disk from filling. |

Every implementation task and automated test should reference a requirement ID. Changing a
requirement means updating its tests and any affected diagram or API contract.

**User story pattern:** the owner can complete the primary workflow without reading source code.
Given valid setup and sample inputs, each published step shows the expected state, records
auditable evidence where relevant, and offers recovery steps when something fails.

**UX principles:** current state, next action and blocked actions are always visible; simulated
metrics or detections are never presented as verified real-world data; destructive or
irreversible operations get a precise confirmation; components are responsive, keyboard-usable
and have labels, loading indicators and empty states.

## 3. Interface

Dark developer-tool style with an optional light mode, an 8 px spacing grid, restrained accent
colours (dark background about #101827, accent #0E9F91, plus defined success, warning and danger
colours) and no decorative animation that hides meaning. Every named surface has its own URL.

| Page | Required content |
| --- | --- |
| Overview | Event rate, active incidents, severity distribution, top rule triggers, feed status. |
| Events explorer | Filters for time, source, actor, IP and category; a drawer showing raw vs normalised event. |
| Incidents | Severity queue, status, analyst notes, related event count, quick actions. |
| Incident detail | Chronological evidence timeline, rule explanation, affected assets, export. |
| Detections | Rule list, thresholds, dry-run on a sample, on/off switch with revision history. |
| Data sources | Import history, synthetic replay controls, validation failures, purge controls. |

**States and accessibility:** skeletons or progress while loading; inline field errors; toasts
only for supplementary status. Every chart has a data-table alternative, units, an accessible
legend and a marker for missing or synthetic data. Confirmation dialogs state the exact effect;
Escape closes non-destructive dialogs; destructive actions need typed or secondary confirmation.
On mobile the sidebar becomes a drawer, metric tiles stack and tables scroll horizontally rather
than dropping data. Focus stays visible, contrast targets WCAG 2.2 AA where applicable, and
reduced-motion preferences are honoured.

## 4. Architecture

Logical flow: synthetic generator or approved file import, then schema validation, normaliser and
deduplicator, then event store and a bounded detection worker, then correlation, incidents and
audit, then a FastAPI query/SSE layer feeding a React analyst dashboard.

| Layer | Default choice |
| --- | --- |
| Frontend | React, TypeScript, Vite; charts with Recharts or SVG |
| Backend | Python 3.12+, FastAPI; async ingestion and rule evaluation |
| Data store | PostgreSQL 16 in local Docker; SQLAlchemy and Alembic |
| Event transport | Bounded asyncio queue on one machine; file replay |
| Collectors | Approved JSONL/CSV file adapter and the synthetic generator only |
| Testing | Pytest, Vitest, Playwright, replay-based golden datasets |
| Operations | Docker Compose; JSON logs; no outbound telemetry |

**Modules:** ingest (permitted local files, size limits, reject reasons); normalise (canonical
envelope, UTC time, stable actor IDs); dedupe (source-specific fingerprint, unique key); rules
(pure, deterministic, versioned functions); correlate (group matches by actor, asset and time
window); incidents (state transitions, notes, append-only evidence); api (paginated, filterable,
authenticated local session); replay (seeded fixtures with speed, pause and reset).

**Trust boundaries:** the browser is untrusted, so authorisation, validation, ownership checks and
irreversible operations run on the server. Files, model output and telemetry are untrusted input.
The database is the source of truth; live browser events are a convenience. Pin major dependency
versions and review licences, vulnerabilities and sources before installing anything.

## 5. Runtime flow and state machine

1. The operator starts a seeded replay or an opt-in import of an authorised log file.
2. The parser enforces the schema, redacts known secret fields, converts to UTC and rejects malformed rows.
3. A stored fingerprint prevents duplicates; a worker evaluates enabled rules over sliding time windows.
4. Each detection records rule version, rationale, confidence and the exact evidence event IDs.
5. The correlator opens or updates an incident; the UI gets a summarised SSE notification.
6. The analyst filters events, records a decision and exports an evidence-rich report.

**Incident states:** open, then acknowledged, then investigating, then resolved; a resolved
incident can be reopened and goes back to investigating. Every change needs an optimistic version
match and writes a permanent `incident_action` row. Events are immutable once normalised.

**Reliability rules:** every mutation has a stable identity, an authorisation check and a durable
result before the UI reports success. SSE delivery is not assumed reliable; clients reconnect by
cursor or reload a canonical snapshot. Store UTC and convert only for display. Uncertain external
actions need an explicit retry policy; non-idempotent ones need manual resolution after an
ambiguous failure.

## 6. Data model

Minimal logical schema (indexes on foreign keys, time-window queries and idempotency keys;
explicit migrations only, never creating or dropping tables at application start-up):

| Table | Key fields |
| --- | --- |
| source | id (UUID), kind, label, authorised, created_at |
| event | id, source_id, event_time (UTC), received_at, kind, actor, asset, ip, data_json, fingerprint (unique) |
| rule | id (text), version, enabled, severity, config_json |
| detection | id, rule_id and version, score, description, detected_at, fingerprint (unique) |
| detection_event | detection_id, event_id (composite primary key) |
| incident | id, title, severity, status, assignee, first_seen, last_seen, updated_at |
| incident_detection | incident_id, detection_id |
| incident_action | id, incident_id, actor, action, note, created_at |

Further rules: migrations are reviewed, monotonic steps with rollback or backup notes; the database
enforces referential integrity and the service layer enforces ownership and security; timestamps
are UTC with creation and update metadata; external IDs are UUIDs or opaque values, never
guessable integers; demo and seed data live in a separate logical namespace.

## 7. API surface

Base URL `http://127.0.0.1:<port>`. Schemas are documented through generated OpenAPI or a
checked-in JSON schema. JSON is UTF-8. List endpoints have bounded page sizes and stable sorting.

| Method | Path | Purpose | Success |
| --- | --- | --- | --- |
| POST | /api/v1/sources/import | Upload JSONL/CSV with explicit consent | 202, import_job_id |
| POST | /api/v1/replay/start | Start a seeded fixture replay | 202, replay_id |
| POST | /api/v1/replay/stop | Stop the simulation | 202 |
| GET | /api/v1/events | Cursor pagination and filters | 200, items and next_cursor |
| GET | /api/v1/incidents | List by severity, status and time | 200 |
| GET | /api/v1/incidents/{id} | Incident with evidence and rule explanations | 200 |
| PATCH | /api/v1/incidents/{id} | Guarded status or assignee change | 200, incident and version |
| GET | /api/v1/rules | List revisioned rules | 200 |
| PUT | /api/v1/rules/{id} | Update thresholds with a version precondition | 200 |
| GET | /api/v1/stream | SSE incident and event summaries | 200, event stream |

**Canonical errors:** 400 malformed request with field-level errors; 401/403 not signed in or not
permitted, never revealing a protected record; 404 not found or not visible; 409 version or
idempotency conflict (reload); 413/422 oversized or semantically invalid; 429/503 rate limit,
overload or temporary dependency failure (back off); 500 unexpected, with an opaque correlation ID.

**Streaming contract:** records are `{id, type, occurred_at, resource_id, payload}`. On reconnect the
client sends its last event ID; if that history has expired the server tells the client to resync
and fetch a fresh snapshot. Streamed updates are never the only basis for correctness.

## 8. Detection rules and algorithms

Any score or heuristic must expose its inputs, limits and configuration and must not be presented
as a verified conclusion.

| Rule | Behaviour |
| --- | --- |
| 01 Brute force | At least 8 failed logins for the same actor and source IP within a rolling 5 minutes; emit at most once per 10 minutes per key. |
| 02 Suspicious success | A successful login within 2 minutes of a brute-force detection for the same actor; raise the severity. |
| 03 Impossible travel | Synthetic demo only. Compare successive successful logins by great-circle distance and elapsed time; flag above 900 km/h when both locations are valid. |
| 04 Process burst | More than 30 `process_start` events on one asset within 60 seconds; threshold configurable. |
| 05 Risk score | Weighted rule severity from 0 to 100, showing each component's contribution; never treated as proof of compromise. |
| 06 Ingestion limits | Batches of at most 500 events, a bounded queue of 10,000, clear 429/503 on overload; default retention 30 days. |

Avoid ambiguous local timestamps, validate numeric bounds at the API and database, store a
deduplication or version key with any operation that may be retried, and never infer missing
data: mark it absent, stale or unknown.

## 9. Security, privacy and threat model

Default posture: local-first, least privilege, deny by default, no hidden uploads, no third-party
telemetry. Security behaviour must be verified by tests, not only documented.

| Threat | Required mitigation |
| --- | --- |
| Personal information | Only synthetic or approved inputs; usernames and IPs masked in exports by default. |
| Untrusted log content | Escape rendered fields, validate JSON, never execute strings or render HTML. |
| Import attack | 25 MB maximum, CSV/JSONL only, extension and content validation. |
| Alert manipulation | Immutable raw event hash, detection provenance, versioned rules. |
| Unsafe exposure | Listen on localhost by default; require authentication before any remote bind. |
| Retention | Operator-controlled purge; deletions audited without copying raw secret values. |

Cross-cutting controls: validate size, type, ranges and ownership on every read and write;
parameterised queries and output encoding; secrets only in environment variables or an OS secret
store, never in Git, screenshots or fixtures; a `.env.example` with names and safe placeholders
only, with `.env` and real data gitignored; security-relevant mutations logged with correlation IDs
but without tokens or sensitive content; lockfiles, official sources and a lightweight software
bill of materials. Document what data is collected and why, retention, deletion, backup
implications and any remote processing.

## 10. Quality assurance

Test pyramid: unit tests for calculations and state logic, integration tests across API, database
and worker, a short Playwright journey for the primary story, and negative tests for misuse and
untrusted input. Network and model calls are mocked by default.

Minimum scenarios: schema validation, timestamp conversion, fingerprint stability and every rule
threshold boundary (unit); a fixed-seed golden replay with exact detections and grouping; a
10,000-event import that preserves counts, quarantines invalid rows and ignores duplicates; the
E2E path start replay, alert, investigate, resolve, report with live update; failure cases (database
restart, interrupted import, future timestamps, empty files, extreme cardinality, huge fields);
security cases (log XSS never executes, imports outside the permitted path and oversized input
denied).

| Release gate | Definition of done |
| --- | --- |
| Static quality | Formatting, linting and type checks pass; no unrecorded critical security finding. |
| Unit and integration | All P0 business rules tested; suite passes on a clean clone. |
| End-to-end | Primary workflow passes from a fresh seeded environment; failure and empty states visible. |
| Performance | Machine specs and a reproducible benchmark procedure recorded; no invented numbers. |
| Accessibility | Keyboard journey, labels and contrast reviewed; chart data accessible. |
| Documentation | Architecture, API, fixtures, setup, safety notes and known limitations match behaviour. |

Fixtures use fixed seeds and invented names, accounts, devices and logs. A failing regression must
be reproducible with one documented command.

## 11. Deployment and operations

Supported targets: Windows 11 with PowerShell (optionally WSL2), plus Linux and macOS where the
dependencies allow. Tools come only from official sites or vetted registries; setup must not fetch
or run unknown scripts.

Expected layout: `apps/dashboard/`, `services/api/`, `services/detector/`, `packages/event-schema/`,
`fixtures/replay/`, `tests/golden/`, `docs/threat-model.md`, `docker-compose.yml`.

| Setting | Default and meaning |
| --- | --- |
| APP_ENV | development, demo, test or production |
| APP_HOST | 127.0.0.1; never silently 0.0.0.0 |
| APP_PORT | Project-specific local port |
| DATABASE_URL | Local connection; no hard-coded credentials |
| LOG_LEVEL | INFO; secrets and sensitive records redacted |
| DEMO_MODE | true for public showcase fixtures, false for owner data |
| DATA_DIR | Writable local directory outside Git |
| RETENTION_DAYS | Project-defined retention, safely overridable |

Runbook: clone, review README and dependencies, install pinned tools, copy `.env.example` to `.env`;
apply versioned migrations and seed demo data with an explicit command; run backend and frontend
separately or through Docker Compose; check `/health`, load the demo scenario and run a smoke test;
back up before migrations and document export and purge; on failure, read logs by correlation ID
and retry only operations documented as safe. Health endpoints separate liveness from dependency
readiness and expose version, build SHA, worker status and queue depth without secrets. User-facing
errors say what failed and what to do next.

## 12. Roadmap, definition of done and risks

Day plan: D1 schema, sources, PostgreSQL, ingestion API; D2 generator, import pipeline, event
explorer; D3 four rules with evidence and golden fixtures; D4 correlation, state machine, audit
notes; D5 dashboard, SSE, exports, filters; D6 load, security, failure and accessibility tests;
D7 demo scenario, READMEs and release. Work in vertical slices.

A feature is done when it satisfies a requirement ID with at least one positive and one negative
test, shows loading, success, empty and failure states, validates input and checks permissions on
the server, makes durable migration-safe changes with correlation IDs in logs, and is documented
and demoable without personal data or paid services.

Risks and mitigations: false positives (rationale, tunable thresholds, correlation); sensitive input
logs (synthetic first, opt-in, local storage, export masking); high volume (backpressure, batching,
indexes, retention); misleading security claims (label it a defensive lab, document untested threats).

## 13. Acceptance

Go/no-go checklist:

- A one-click seeded replay raises reproducible credential-attack and process-burst incidents.
- Every alert identifies its source events, rule version and threshold.
- Malformed CSV/JSONL rows are reported without crashing ingestion.
- An incident can be acknowledged, investigated and resolved with a preserved audit trail.
- No host is scanned or accessed during the default demo.

The five-minute demo covers the README and architecture, the trust boundary and technology choices,
the primary workflow, one failure or denied case with recovery, and the tests, source tree and roadmap.

Portfolio deliverables: README (product statement, architecture, demo screenshots, run commands,
stack, safety notes, limitations); a copy of the spec as `docs/design-spec.pdf`, `docs/architecture.md`
and `docs/adr/` entries; at least one screenshot each of the overview, the primary workflow and an
output or detail view; reproducible fixtures and test commands; a tagged GitHub release; LICENSE,
CONTRIBUTING.md, SECURITY.md and CHANGELOG.md.

## 14. Developer and AI-agent hand-off

Turn P0 IDs into issue-sized tasks; define one schema migration and typed API definitions first;
build an offline deterministic end-to-end demo before real adapters; keep business logic separate
from UI and persistence; run all checks at each milestone and report tests, commit hash, limitations
and unimplemented IDs; never invent API behaviour, paid integrations or secrets; record deviations
as ADRs. An AI developer may write code, tests, docs and local fixtures, but must not buy
subscriptions, enable paid APIs, upload private data, disable safety checks, run unknown installers,
push secrets or expose the service publicly.

Expected return: versioned source with migrations and a sample environment; screenshots or
recordings with demo instructions; exact test commands and totals; threat review, dependency list
and local permissions; a traceability checklist of P0/P1 IDs; a version tag, changelog, limitations
and next steps.

## 15. Future work and locked decisions

Post-v1 ideas: a Sigma-inspired rule adapter (after licence review), an optional trusted host
collector, historical incident search and batch rule evaluation.

Locked for the initial version: single-owner, local-first MVP; no dependency on paid services;
any integration needing permissions, network access or cost is opt-in and documented; demo mode is
reproducible and labelled synthetic, with no fabricated measurements; least privilege throughout.

Open decisions to record as ADRs: naming and branding, exact library versions, measured performance
on target hardware, and hosting for any optional public demo.

Release checklist: traceability complete; architecture and database diagrams match the code; API
schema exported and reviewed; threat model and privacy notes published; demo seeded with synthetic
data only; setup verified from a clean clone; automated and accessibility tests pass; screenshots,
LICENSE, README and CHANGELOG present; no secrets, private data or paid services required.

## Where this repository differs from the spec's wording

These are differences in naming or scope, not missing features. Each is recorded as an ADR in
`docs/adr/`.

- Rules are numbered ST-R001 to ST-R005. ST-R001 to ST-R004 are spec rules 01 to 04. ST-R005 is the
  P1 volume baseline (ST-F09) and ships disabled. Rule 05 (risk score) is a scoring function rather
  than a rule, and rule 06 (ingestion limits) is configuration.
  See [ADR 0009](adr/0009-rule-ids-and-spec-rule-mapping.md).
- The spec's single "Detections" page is two pages: **Detections** (stored detections) and **Rules**
  (thresholds, dry-run, enable/disable, revision history). There are also **Reports** and
  **System health** pages. See [ADR 0010](adr/0010-dashboard-page-structure.md).
- The API adds endpoints beyond the spec's table: session sign-in, sign-out and current session,
  replay pause, resume and status, local-folder import and the list of local files, import history,
  the list of sources, the detection list, event, detection and rule detail, rule dry-run, report
  export, stats, system status, audit log, data purge and the `/health` endpoints. The schema adds
  tables for rule revisions, import jobs and rejects, replay runs, the audit log, the SSE outbox and
  sessions. See [ADR 0011](adr/0011-api-endpoints-and-tables-beyond-the-spec.md).
- The spec states P0 items are required before v1.0.0. The owner brief set the first public tag to
  v0.1.0 ([ADR 0012](adr/0012-first-release-tagged-v0-1-0.md)). v1.0.0 was tagged once every spec
  requirement and release gate was verified ([ADR 0013](adr/0013-release-1-0-0.md)).

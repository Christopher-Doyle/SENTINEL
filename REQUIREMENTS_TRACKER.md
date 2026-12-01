# Requirements tracker

Snapshot date: **2026-12-01** (code at commit `3f4ece5`, after the first push). Requirement IDs ST-F01..ST-F09 and ST-N01..ST-N03 are the design
specification's own (summary: [`docs/specification-summary.md`](docs/specification-summary.md)).
Each spec requirement is broken into numbered acceptance criteria drawn from the spec text
(sections 02 to 13). BR-xx rows come from the owner's brief. SG-xx rows are release gates and
deliverables that the spec lists outside the requirement table.

## Summary

| Status | Count |
| --- | --- |
| Complete | 108 |
| Implemented | 17 |
| In progress | 2 |
| Not started | 3 |
| Not applicable | 0 |
| **Total** | **130** |

**Completion: 83.1%**, calculated as Complete / (Total − Not applicable) = 108 / (130 − 0) = 108 / 130.
Previous snapshots: 82.3% (107 / 130) after CI first passed on GitHub, 81.5% (106 / 130) at release preparation, 73.1% (95 / 130) earlier on 2026-12-01, and 69.2% (90 / 130) on 2026-11-30.
Every row counts once, including the BR-01 summary row and its eleven step rows.

By section: spec requirements (ST-*) 70 of 81 Complete (11 Implemented, 0 Not started);
owner brief (BR-*) 31 of 37 Complete; spec release gates (SG-*) 7 of 12 Complete.

Status changes in release preparation: BR-02, BR-09.2, BR-09.4, BR-09.5, BR-09.6, BR-09.12,
BR-10.2, BR-12, SG-02, SG-04 and SG-08 became Complete, all verified on a clean clone or by a recorded
check. After the first push, CI passed on GitHub and BR-08 became Complete. The owner published the
GitHub release for `v0.1.0` on 2026-12-01, so SG-12 became Complete. The items still open need the owner:
permission for `.env.example` (BR-09.13); whether to publish the spec PDF (SG-09). Also open: an
SBOM (SG-06), the ADR naming review (SG-07) and the database-restart failure scenario (SG-10).

### Status definitions

| Status | Meaning |
| --- | --- |
| Complete | Implemented, integrated and verified by an automated test or a recorded manual check. |
| Implemented | Code exists but has not been verified end to end. |
| In progress | Work has started but is not finished, or exists only as uncommitted drafts. |
| Not started | No work yet. |
| Not applicable | Does not apply to this release; the reason is stated. |

### Verification runs behind this snapshot (local machine)

| Date | Check | Result |
| --- | --- | --- |
| 2026-12-01 | `pytest -q` (unit and integration, PostgreSQL 16), at `157c5cc` | 272 passed |
| 2026-12-01 | `ruff check`, `mypy` (strict) | clean |
| 2026-12-01 | `npm test` (Vitest, `apps/dashboard`) | 27 passed |
| 2026-12-01 | `npm run e2e` (Playwright, Chromium, built dashboard against a freshly migrated test database) | 20 passed |
| 2026-12-01 | `docker compose up` stack after commit `7f7fc0c` (manual) | `migrate` exited 0; `app` healthy; no owner database URL in the `app` container's environment |
| 2026-12-01 | `docker ps` (db container still running) | `sentinel-db-1` published as `127.0.0.1:5433->5432/tcp` |
| 2026-12-01 | `python -m sentinel_api.cli export-openapi` to a temporary file, then a diff against `docs/openapi.json` | identical |
| 2026-12-01 | Every `path::test` citation in `docs/security-coverage-matrix.md` (65 citations) checked against the test sources | all exist |
| 2026-12-01 | `CLAUDE.md` layout and commands checked against the repository (paths, `scripts/`, npm scripts `lint`, `typecheck`, `test`, `build`, `e2e`) | match |
| 2026-11-30 | `npm run lint` (ESLint, `apps/dashboard`) | clean |
| 2026-11-30 | `docker build` from the repo `Dockerfile` (includes `npm run build`, which runs `tsc -b`), then container start | healthy; migrations applied; runs as uid 10001; unauthenticated API call returns 401 |

None of these checks has run on GitHub Actions yet. All commits are local.

### Evidence conventions

- `tests/...::name` is a pytest test. `[param]` marks a parametrised case.
- `e2e/<file>` is relative to `apps/dashboard/`, and "step N" is a `test.step` inside
  "analyst workflow: replay to resolved incident, report and audit trail" in `01-workflow.spec.ts`.
- Vitest files live under `apps/dashboard/src/`, and the `it(...)` title is quoted.

---

## Spec requirements

### ST-F01 (P0): Import JSONL/CSV logs and validate against a versioned event schema

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F01.1 | JSONL upload through `POST /api/v1/sources/import` returns 202 and an `import_job_id`, and the job completes. | Complete | `tests/integration/test_ingestion_api.py::test_import_jsonl_with_malformed_rows_reports_without_crashing` |
| ST-F01.2 | CSV import is supported; rows with the wrong column count are rejected one by one. | Complete | `tests/integration/test_ingestion_api.py::test_csv_import_and_column_mismatch` |
| ST-F01.3 | Import requires explicit consent (spec section 07). | Complete | `tests/integration/test_ingestion_api.py::test_import_requires_explicit_consent`; e2e/01-workflow.spec.ts step 3 (consent checkbox) |
| ST-F01.4 | Malformed rows are reported with line number and reason, and ingestion keeps going (spec section 13 checklist). | Complete | `test_import_jsonl_with_malformed_rows_reports_without_crashing` (5 rejects: timezone, invalid JSON, enum); e2e/01-workflow.spec.ts step 3 ("Rejected rows" drawer) |
| ST-F01.5 | Records are validated against schema version 1.0. Unsupported versions, naive (timezone-less) or future timestamps, unknown kinds and malformed fields are rejected with the field name. | Complete | `tests/unit/test_normalise.py::test_invalid_records_are_rejected_with_field` [parametrised], `::test_future_timestamp_within_skew_is_accepted` |
| ST-F01.6 | A machine-readable, versioned JSON Schema for the event envelope is published in `packages/event-schema/` and kept in step with the code. | Complete | `packages/event-schema/event.schema.json`; `tests/unit/test_event_schema.py::test_kinds_match_the_code`, `::test_schema_version_matches`, `::test_limits_match_the_code`, `::test_accepted_fixture_records_fit_the_schema` |
| ST-F01.7 | Upload limits: 25 MB maximum (413), only `.jsonl`/`.ndjson`/`.csv`, with both extension and content checked (spec section 09, "Import attack"). | Complete | `test_ingestion_api.py::test_oversized_upload_rejected`, `::test_unsupported_extension_and_content_rejected`; e2e/02-security.spec.ts "invalid files are rejected with a clear message" |
| ST-F01.8 | Local-file import reads only from the configured imports folder; path traversal is denied. | Complete | `test_ingestion_api.py::test_local_import_path_traversal_denied`, `::test_local_import_from_permitted_directory` |
| ST-F01.9 | A 10,000-event import keeps exact counts, quarantines invalid rows and ignores duplicates (spec section 10). | Complete | `test_ingestion_api.py::test_ten_thousand_event_import_preserves_counts` |
| ST-F01.10 | Import history and per-job validation failures are visible to the operator and audited. | Complete | `test_ingestion_api.py::test_import_history_and_audit`; e2e/01-workflow.spec.ts step 3 |

### ST-F02 (P0): Generate safe, repeatable simulated logs from a fixed seed

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F02.1 | The generator is deterministic for a given seed and uses invented identities and RFC 5737 documentation IP addresses only. | Complete | `tests/unit/test_golden_replay.py::test_generator_is_deterministic_and_uses_documentation_ips`, `::test_attack_structure_is_seed_independent` |
| ST-F02.2 | Golden replay: the fixed-seed scenarios produce exactly the expected detections and incident grouping. | Complete | `tests/unit/test_golden_replay.py::test_golden_detections_and_incidents` (against `tests/golden/expected_detections.json`); `tests/integration/test_workflow_api.py::test_full_demo_replay_produces_golden_incidents` |
| ST-F02.3 | A one-click seeded replay raises reproducible credential-attack and process-burst incidents (spec section 13 checklist). | Complete | e2e/01-workflow.spec.ts steps 2 and 5 ("Run demo replay"); `test_full_demo_replay_produces_golden_incidents` |
| ST-F02.4 | Replay start and stop return 202; a second concurrent start returns 409; pause and resume work. | Complete | `test_workflow_api.py::test_concurrent_replay_conflict_pause_resume_stop` |
| ST-F02.5 | Replay speed is adjustable, and demo data can be reset and replayed. | Complete | e2e/01-workflow.spec.ts "replaying the same scenario and seed is idempotent" (Speed selector); `test_workflow_api.py::test_purge_requires_typed_confirmation_and_is_audited` (replay after reset) |
| ST-F02.6 | The baseline (benign) scenario produces no detections. | Complete | `test_workflow_api.py::test_baseline_scenario_has_no_detections` |

### ST-F03 (P0): Normalise, hash and deduplicate events

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F03.1 | Records map to the canonical envelope with UTC time and stable, case- and Unicode-folded actor IDs. | Complete | `tests/unit/test_normalise.py::test_valid_record_is_normalised_to_utc_and_casefolded`, `::test_alternative_time_field_names`, `::test_unicode_compatibility_forms_fold_to_one_actor` |
| ST-F03.2 | Known secret fields are redacted before storage (spec section 05, step 2). | Complete | `test_normalise.py::test_secret_fields_are_redacted_recursively_and_inline`; `test_ingestion_api.py::test_hostile_content_is_stored_as_inert_text_and_secrets_redacted`; e2e/02-security.spec.ts "hostile imported content renders as inert text" (`[REDACTED]`) |
| ST-F03.3 | The SHA-256 of the original raw bytes is kept as tamper evidence. | Complete | `test_normalise.py::test_raw_hash_uses_original_bytes` |
| ST-F03.4 | The fingerprint is stable and source-specific, and the database enforces it as unique. | Complete | `test_normalise.py::test_fingerprint_is_stable_and_source_specific`, `::test_event_id_and_dedupe_key_fingerprints`; `tests/integration/test_database.py::test_unique_fingerprint_and_foreign_keys_enforced` |
| ST-F03.5 | Re-importing the same data stores no duplicate events. | Complete | `test_ingestion_api.py::test_reimport_is_deduplicated` |
| ST-F03.6 | Events cannot be changed after normalisation (spec section 05). | Complete | `test_database.py::test_append_only_and_immutable_tables` [`UPDATE event ...`] |

### ST-F04 (P0): Run explainable rule detections with configurable thresholds

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F04.1 | Rule 01 / ST-R001: 8 or more failed logins for the same actor and IP within a rolling 5 minutes; at most one detection per key per 10 minutes. | Complete | `tests/unit/test_rules.py::TestBruteForce` (`test_seven_failures_do_not_trigger`, `test_eighth_failure_triggers_with_evidence`, `test_window_boundary_exactly_five_minutes_counts`, `test_suppression_emits_once_per_ten_minutes`, `test_keys_are_actor_and_ip`) |
| ST-F04.2 | Rule 02 / ST-R002: a successful login within 2 minutes of an ST-R001 detection for the same actor, at raised severity. | Complete | `test_rules.py::TestSuspiciousSuccess` (`test_success_at_120_seconds_triggers`, `test_success_after_121_seconds_does_not`, `test_success_before_detection_does_not`) |
| ST-F04.3 | Rule 03 / ST-R003: impossible travel above 900 km/h between successive successful logins, only when both locations are valid, and only for synthetic data. | Complete | `test_rules.py::TestImpossibleTravel` (`test_flags_speed_over_threshold`, `test_boundary_speed_at_threshold_not_flagged`, `test_missing_coordinates_are_not_inferred`, `test_synthetic_only_ignores_imported_events_by_default`) |
| ST-F04.4 | Rule 04 / ST-R004: more than 30 process starts on one asset within 60 seconds. | Complete | `test_rules.py::TestProcessBurst` (`test_thirty_starts_do_not_trigger`, `test_thirty_one_starts_within_sixty_seconds_trigger`, `test_thirty_one_starts_over_more_than_sixty_seconds_do_not`) |
| ST-F04.5 | Rule 05: a 0 to 100 risk score showing each component's contribution, presented as explainable and not as proof. | Complete | `tests/unit/test_scoring_lifecycle.py::test_score_components_and_cap`, `::test_severity_bands`, `::test_incident_score_rewards_correlated_rules`; e2e/01-workflow.spec.ts step 7 ("How the score of N was built") |
| ST-F04.6 | Thresholds can be configured within declared bounds through `PUT /api/v1/rules/{id}` with a version precondition (stale version returns 409). Each change creates a revision. | Complete | `test_rules.py::TestBruteForce::test_threshold_is_configurable`, `::test_invalid_config_rejected`; `test_workflow_api.py::test_rules_listing_update_and_dry_run` |
| ST-F04.7 | A dry run evaluates candidate thresholds against stored events without storing anything. | Complete | `test_workflow_api.py::test_rules_listing_update_and_dry_run` |
| ST-F04.8 | Rules can be switched off, and a disabled rule does not fire. | Complete | `test_workflow_api.py::test_disabled_rule_does_not_fire_and_records_rule_version` |
| ST-F04.9 | Every detection explains itself: thresholds, observed values and rationale. | Complete | `test_workflow_api.py::test_incident_detail_has_evidence_explanations_and_timeline`; `test_rules.py::test_every_rule_describes_its_parameters`; `components/components.test.tsx` "explains observed values against the rule version thresholds" |
| ST-F04.10 | The rules page in the UI shows the rule list and thresholds and offers dry run, on/off and revision history (spec section 03, "Detections"). | Implemented | `apps/dashboard/src/pages/Rules.tsx`. Only covered by the axe scan of `/rules` in e2e/03-accessibility.spec.ts; no functional UI test edits, dry-runs or toggles a rule. |

### ST-F05 (P0): Group detections into incidents and preserve evidence

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F05.1 | Detections that share an actor or asset within the correlation window join one incident. | Complete | `tests/unit/test_scoring_lifecycle.py::test_correlates_by_actor_or_asset_within_window`; `test_workflow_api.py::test_full_demo_replay_produces_golden_incidents` (3 incidents; the critical one combines ST-R001, ST-R002 and ST-R003) |
| ST-F05.2 | Resolved incidents do not absorb new detections. | Complete | `test_scoring_lifecycle.py::test_resolved_incidents_do_not_absorb_new_detections` |
| ST-F05.3 | Incident detail returns evidence events, rule explanations and a chronological timeline of events, detections and actions. | Complete | `test_workflow_api.py::test_incident_detail_has_evidence_explanations_and_timeline`; e2e/01-workflow.spec.ts steps 7 and 8 |
| ST-F05.4 | Evidence and analyst history are append-only, and the database owner role cannot bypass this. | Complete | `test_database.py::test_append_only_and_immutable_tables`, `::test_owner_cannot_bypass_append_only_trigger` |
| ST-F05.5 | Opening an incident publishes a summarised SSE notification. | Complete | `test_workflow_api.py::test_sse_stream_announces_new_incidents` |

### ST-F06 (P0): Near-real-time monitoring dashboard and event filters

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F06.1 | Overview shows stored-event and incident key figures plus an events/detections chart, labelled as synthetic lab data. | Complete | e2e/01-workflow.spec.ts step 6; `test_workflow_api.py::test_full_demo_replay_produces_golden_incidents` (`/api/v1/stats/overview` totals and series) |
| ST-F06.2 | Overview also shows severity distribution, detections by rule and ingestion feed status. | Implemented | `apps/dashboard/src/pages/Overview.tsx` (panels "Severity distribution", "Detections by rule", "Ingestion and pipeline"). The stats API is tested (`detections_by_rule` in `test_full_demo_replay_produces_golden_incidents`), but no UI test asserts these panels. |
| ST-F06.3 | SSE stream uses `{id, type, occurred_at, resource_id, payload}`, resumes from `Last-Event-ID`, and sends a resync instruction when history has expired. | Complete | `test_workflow_api.py::test_sse_stream_announces_new_incidents`, `::test_sse_resync_when_cursor_expired` |
| ST-F06.4 | Dashboard views refresh from the SSE stream without a manual reload ("with live update", spec section 10). | Implemented | `apps/dashboard/src/hooks/useLiveStream.ts`, used in `App.tsx`, `AppShell.tsx` and `Events.tsx`. No automated test asserts a UI update triggered by a stream message. |
| ST-F06.5 | The events API pages by cursor with a bounded page size, validates filters and treats search text as a literal (parameterised). | Complete | `test_ingestion_api.py::test_events_cursor_pagination_and_filters` |
| ST-F06.6 | The events explorer filters by search, kind, actor and origin, and its drawer shows the normalised and raw record. | Complete | e2e/02-security.spec.ts "hostile imported content renders as inert text" (`/events?origin=imported&q=...`, "Raw record" tab); e2e/01-workflow.spec.ts step 8 |
| ST-F06.7 | The events explorer filters by time range and by individual source (spec section 03). | Implemented | Commit `9e9d138`: `apps/dashboard/src/pages/Events.tsx` has Time range (15m, 1h, 24h, 7d), Source and Source IP controls synced to the URL. `pages/pages.test.tsx` "sends the time range, source and IP filters from the URL to the API" checks that `since`, `source_id` and `ip` reach the API. No test checks that the API's `since`/`until`/`source_id` filters narrow the results (`test_events_cursor_pagination_and_filters` only checks that a naive `since` gives 400). |
| ST-F06.8 | Every chart has a data-table alternative. | Complete | `components/components.test.tsx` "offers the plotted values as a table"; e2e/01-workflow.spec.ts step 6 ("Show data table") |
| ST-F06.9 | Accessibility: no serious or critical axe violations (WCAG 2.0/2.1 A and AA rule sets) on every page; keyboard skip link and navigation; mobile drawer at 390 px with no horizontal overflow. | Complete | e2e/03-accessibility.spec.ts (all tests) |
| ST-F06.10 | WCAG 2.2 AA contrast target, reduced-motion support and an optional light theme. | Implemented | `apps/dashboard/src/styles/tokens.css` (light theme), `styles/app.css` (`prefers-reduced-motion`), `src/lib/theme.ts`. Automated checks use WCAG 2.1 tag sets and the dark theme only; the light theme and WCAG 2.2-specific criteria have not been checked. |
| ST-F06.11 | Empty, loading and error states are shown, and errors offer a retry and a reference ID. | Complete | `components/components.test.tsx` "shows the message, a short reference and a retry action"; e2e/01-workflow.spec.ts step 1 ("No telemetry yet") |

### ST-F07 (P0): Analyst can acknowledge, assign, resolve and reopen incidents

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F07.1 | State machine: open → acknowledged → investigating → resolved, and resolved → reopened → investigating. Other transitions are rejected (422). | Complete | `test_scoring_lifecycle.py::test_valid_transitions`, `::test_invalid_transitions`, `::test_allowed_transitions_listing`; `test_workflow_api.py::test_incident_lifecycle_with_audit_trail` |
| ST-F07.2 | An incident can be assigned to an analyst. | Complete | `test_incident_lifecycle_with_audit_trail`; e2e/01-workflow.spec.ts step 9 |
| ST-F07.3 | Resolving requires a resolution and a note; reopening requires a note. | Complete | `test_incident_lifecycle_with_audit_trail`; e2e/01-workflow.spec.ts step 9 (inline field errors) |
| ST-F07.4 | Every change needs an optimistic version match; a stale version returns 409. | Complete | `test_workflow_api.py::test_optimistic_version_conflict` |
| ST-F07.5 | Every change writes a permanent `incident_action` row and an audit entry, so the audit trail is preserved (spec section 13 checklist). | Complete | `test_incident_lifecycle_with_audit_trail`; e2e/01-workflow.spec.ts steps 9 and 11 |
| ST-F07.6 | Protected fields (severity, title, score, id) cannot be set through PATCH, and invalid values are rejected without side effects. | Complete | `test_workflow_api.py::test_mass_assignment_and_invalid_patches_rejected` [7 cases]; `::test_unknown_incident_is_404` |
| ST-F07.7 | The incidents list filters by severity and status and supports search. | Complete | `test_workflow_api.py::test_incident_filters_and_search`; e2e/01-workflow.spec.ts step 5 (Origin filter) |

### ST-F08 (P0): Export Markdown or JSON incident report

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F08.1 | `GET /api/v1/incidents/{id}/report` exports Markdown or JSON as an attachment, including detections with their evidence. | Complete | `test_workflow_api.py::test_reports_are_masked_by_default_and_escape_content` |
| ST-F08.2 | Usernames and IPs are masked by default; an unmasked export needs an explicit request; both are audited (spec section 09). | Complete | `test_reports_are_masked_by_default_and_escape_content` (also asserts the assignee is masked, commit `1b7effe`); `test_scoring_lifecycle.py::test_masking_is_stable_and_hides_identifiers`; `tests/unit/test_config.py::test_report_mask_salt_is_secret_and_per_install` (pseudonyms keyed by a per-install secret salt); e2e/01-workflow.spec.ts step 10 |
| ST-F08.3 | Report content is escaped, so evidence cannot inject markup. | Complete | `tests/unit/test_report_escaping.py::test_md_escaping` (including URLs after `_` or a digit, `ftp://` and upper case, commit `9c740d2`), `::test_md_never_emits_raw_angle_brackets_or_newlines`; `tests/unit/test_security_regressions.py::test_redos_worst_cases_finish_quickly` (`report.md` cases) |
| ST-F08.4 | The Reports page previews the report as plain text and downloads it. | Complete | e2e/01-workflow.spec.ts step 10 |

### ST-F09 (P1): Optional statistical anomaly baseline for event volume

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-F09.1 | ST-R005 flags a per-minute volume spike against a z-score baseline and ignores normal variation. | Complete | `test_rules.py::test_volume_anomaly_z_score` |
| ST-F09.2 | The baseline is optional: it is listed but disabled by default. | Complete | `test_workflow_api.py::test_rules_listing_update_and_dry_run` (asserts ST-R005 `enabled` is false) |
| ST-F09.3 | When enabled, ST-R005 runs in the ingestion pipeline and stores detections. | Implemented | `services/api/sentinel_api/services/pipeline.py` (`VolumeAnomalyRule` series evaluation). No integration test enables the rule and checks for stored detections. |

### ST-N01 (P0): Default data is synthetic; live log access is opt-in and local only

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-N01.1 | Demo data is synthetic and labelled as such in the API, UI and reports. | Complete | `test_full_demo_replay_produces_golden_incidents` (`is_demo`); `test_reports_are_masked_by_default_and_escape_content` (`data_origin`); e2e/01-workflow.spec.ts step 6 ("Synthetic lab data") |
| ST-N01.2 | Non-synthetic data enters only through an explicit, consented import. | Complete | `test_ingestion_api.py::test_import_requires_explicit_consent`; `::test_local_import_from_permitted_directory` (consent false gives 400) |
| ST-N01.3 | File access is limited to the configured local imports folder. | Complete | `test_ingestion_api.py::test_local_import_path_traversal_denied` |
| ST-N01.4 | The service binds to 127.0.0.1 by default and refuses a non-loopback bind unless an access token is configured. | Complete | `services/api/sentinel_api/config.py` (`app_host` default `127.0.0.1`); `tests/unit/test_security_regressions.py::test_refuses_non_loopback_bind_without_a_token`, `::test_loopback_without_token_generates_a_one_time_token`; `tests/unit/test_config.py::test_loopback_detection` |
| ST-N01.5 | Every endpoint except health requires an authenticated local session. | Complete | `test_auth_and_http.py::test_endpoints_require_a_session` [9 endpoints]; e2e/02-security.spec.ts "pages require a session and a wrong token is rejected"; Docker container check (unauthenticated API returns 401) |
| ST-N01.6 | No host is scanned or contacted during the default demo, and there is no outbound telemetry (spec section 13 checklist). | Implemented | Code review 2026-11-30: no HTTP client or socket library is imported under `services/` (only `urllib.parse` for URL parsing). No automated network-egress test. |
| ST-N01.7 | Docker Compose publishes ports on 127.0.0.1 only. | Implemented | `docker-compose.yml` (`127.0.0.1:` bindings for `db` and `app`; `migrate` publishes none). The Compose stack has run end to end (2026-12-01, after `7f7fc0c`), and `docker ps` on 2026-12-01 showed `db` as `127.0.0.1:5433->5432/tcp`. The `app` container's published address was not recorded, so the requirement is not yet fully verified. |

### ST-N02 (P0): Every detection stores rule ID/version and matched evidence IDs

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-N02.1 | Each detection stores the rule ID and the rule version that produced it, and keeps that version after the rule changes. | Complete | `test_workflow_api.py::test_disabled_rule_does_not_fire_and_records_rule_version`, `::test_incident_detail_has_evidence_explanations_and_timeline` |
| ST-N02.2 | Each detection links the exact evidence event IDs (`detection_event`), and an event links back to its detections. | Complete | `test_incident_detail_has_evidence_explanations_and_timeline` (8 `auth.failure` events for ST-R001); `test_workflow_api.py::test_event_detail_shows_raw_and_linked_detections`. Note: rules keep at most 50 evidence IDs per detection (`MAX_EVIDENCE` in `services/detector/sentinel_detector/rules.py`). |
| ST-N02.3 | The detection fingerprint is unique, so replays do not duplicate detections. | Complete | `test_workflow_api.py::test_replay_is_idempotent` (detections stay at 5) |
| ST-N02.4 | Rule changes are versioned, with revision history and audit entries. | Complete | `test_workflow_api.py::test_rules_listing_update_and_dry_run` |
| ST-N02.5 | Every alert in the UI shows its source events, rule version and threshold (spec section 13 checklist). | Complete | e2e/01-workflow.spec.ts steps 7 and 8 ("Rule thresholds (v1)", "Evidence: 8 events"); `components/components.test.tsx` "explains observed values against the rule version thresholds" |

### ST-N03 (P0): Ingestion backpressure and retention controls prevent disk exhaustion

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| ST-N03.1 | Oversized uploads (over 25 MB) and request bodies are refused with 413. | Complete | `test_ingestion_api.py::test_oversized_upload_rejected`; `test_auth_and_http.py::test_oversized_json_body_rejected_with_413` |
| ST-N03.2 | Per-field and per-record size limits reject huge fields. | Complete | `test_normalise.py::test_hostile_or_oversized_data_is_rejected`, `::test_total_data_size_limit`, `::test_excessively_long_username_rejected_after_normalisation` |
| ST-N03.3 | Batches hold at most 500 events and the queue is bounded at 10,000; producers wait when it is full. | Implemented | `services/api/sentinel_api/config.py` (`batch_size`, `max_queue_events`), `services/runtime.py` (`enqueue_batch`). No test saturates the queue. |
| ST-N03.4 | Overload is refused clearly: 429 with `Retry-After` when the import queue is full; 503 when the pipeline is saturated or the stored-event ceiling (`MAX_STORED_EVENTS`) is reached. | Implemented | `services/runtime.py` (`submit_import`, `ensure_capacity`), `routers/ingest.py` (`_check_storage`, now also run before replays). The stored-event ceiling is tested on replay start (`test_workflow_api.py::test_replay_respects_demo_mode_and_storage_cap`, 503) and the SSE cap on the stream (`::test_sse_connection_cap`, 503 with `Retry-After`). No test fills the import queue (429), saturates the pipeline (503) or hits the ceiling on an import. |
| ST-N03.5 | Retention defaults to 30 days. Maintenance purges expired events but keeps events used as detection evidence, and audits the purge. | Complete | `test_database.py::test_retention_keeps_evidence_and_purges_old_events`; `config.py` (`retention_days = 30`) |
| ST-N03.6 | The operator can purge demo or imported data. The API requires a typed confirmation phrase and audits the purge. | Complete | `test_workflow_api.py::test_purge_requires_typed_confirmation_and_is_audited` |
| ST-N03.7 | The purge control in the UI requires typing the confirmation phrase. | Implemented | `apps/dashboard/src/pages/DataSources.tsx` ("Delete stored data" panel). No UI test drives it. |

---

## Owner brief requirements

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| BR-01 | The full 11-step analyst workflow passes in a real browser against the built application. | Complete | e2e/01-workflow.spec.ts "analyst workflow: replay to resolved incident, report and audit trail" (20/20 Playwright tests passed, 2026-11-30) |
| BR-01.1 | Step 1: start the application (readiness check, signed-in empty state). | Complete | e2e/01-workflow.spec.ts step 1 |
| BR-01.2 | Step 2: load synthetic telemetry (seeded demo replay, 401/401 events). | Complete | step 2 |
| BR-01.3 | Step 3: process and validate events, including malformed rows. | Complete | step 3 |
| BR-01.4 | Step 4: detection rules fire (ST-R001 to ST-R004 listed). | Complete | step 4 |
| BR-01.5 | Step 5: correlated incidents are generated (critical incident with three rules). | Complete | step 5 |
| BR-01.6 | Step 6: findings are displayed on the dashboard. | Complete | step 6 |
| BR-01.7 | Step 7: investigate an incident (thresholds, score explanation). | Complete | step 7 |
| BR-01.8 | Step 8: review evidence (event drawer, raw record). | Complete | step 8 |
| BR-01.9 | Step 9: update status (acknowledge, assign, investigate, resolve with validation). | Complete | step 9 |
| BR-01.10 | Step 10: generate a masked report (preview and download). | Complete | step 10 |
| BR-01.11 | Step 11: verify audit records (UI audit log and at least 4 `incident.updated` entries for the incident). | Complete | step 11 |
| BR-02 | Clean install: a fresh clone installs and runs by following the README alone. | Complete | Recorded 2026-12-01 from a fresh `git clone` in a temporary folder: `python scripts/bootstrap.py` (55 s), then one `docker compose up -d --build` gave db healthy, `migrate` exited 0 and `app` healthy, all bound to 127.0.0.1. The 11-step workflow then passed over the HTTP API: invalid binary file rejected with 422, replay of 393 events, 5 detections, 3 incidents, evidence, status change, stale version rejected with 409, masked report, audit rows. After `docker compose restart app` the data and audit rows persisted, and replaying the same seed accepted 0 events (393 duplicates). This check found and fixed two bugs: test tooling in the Docker build context, and tests reading the developer's `.env`. |
| BR-03 | Database migrations apply cleanly, downgrade to base and re-apply; the application never creates tables itself. | Complete | `tests/conftest.py` (`migrated_db` runs `alembic upgrade head`); `scripts/e2e_server.py` (down to base, then up, before every E2E run); the Docker container applied migrations on start (2026-11-30), and the Compose one-shot `migrate` service exited 0 before `app` started (2026-12-01); `test_database.py::test_runtime_role_has_least_privilege` [`CREATE TABLE`, `DROP TABLE`, ...] |
| BR-04 | Restart behaviour: after a process restart, unfinished imports and replays are marked interrupted, and the app recovers cleanly. | Implemented | `services/runtime.py` (`recover_interrupted`); `test_database.py::test_restart_marks_unfinished_work_interrupted` covers the recovery routine. A real stop-and-restart of the running app (or a database restart) has not been checked. |
| BR-05 | Replaying the same scenario and seed is idempotent: no duplicate events, detections or incidents. | Complete | `test_workflow_api.py::test_replay_is_idempotent`; e2e/01-workflow.spec.ts "replaying the same scenario and seed is idempotent" |
| BR-06 | Invalid files (wrong extension, binary disguised as text, empty, bad UTF-8, XML entities, oversized) are rejected with a clear message. | Complete | `test_ingestion_api.py::test_unsupported_extension_and_content_rejected`, `::test_oversized_upload_rejected`; e2e/02-security.spec.ts "invalid files are rejected with a clear message" |
| BR-07 | The production build succeeds and the built dashboard is what gets tested and shipped. | Complete | Docker build ran `npm run build` (`tsc -b && vite build`), 2026-11-30; the Playwright suite serves the built dashboard (`scripts/e2e_server.py`) |
| BR-08 | GitHub Actions CI runs lint, type checks, unit/integration tests, E2E and the image build on push and pull request. | Complete | `.github/workflows/ci.yml` runs on push and pull request. Its first GitHub run (2026-12-01, commit `3f4ece5`, run 46602737141) passed all four jobs: backend (ruff, mypy, pytest against a Postgres service), dashboard (lint, typecheck, Vitest, build, npm audit), end-to-end (Playwright with axe) and the container image build. Dependabot is active and opened 10 update PRs after the first push. Eight were merged after CI, two with fixes; Node 25 (end of life) and TypeScript 7 (unsupported by typescript-eslint) were declined. CI then passed on commit `11b2f3b`, with the backend job on Python 3.12 and 3.15. |
| BR-09.1 | Documentation: `CLAUDE.md` (working notes for AI sessions). | Complete | `CLAUDE.md`; its layout, commands and the `docs/` contents it lists were checked against the repository on 2026-12-01 (see the verification table) and match. It tells sessions to read `DEVELOPMENT_STATUS.md` first, which is out of date (BR-09.2). |
| BR-09.2 | Documentation: `DEVELOPMENT_STATUS.md` kept current. | Complete | `DEVELOPMENT_STATUS.md` rewritten 2026-12-01 with the verified state, test counts and open items. |
| BR-09.3 | Documentation: `REQUIREMENTS_TRACKER.md` with traceable acceptance criteria. | Implemented | This file (committed in `2c84e3f`, re-evaluated 2026-12-01); not yet reviewed by the owner. |
| BR-09.4 | Documentation: `CHANGELOG.md`. | Complete | `CHANGELOG.md` (Keep a Changelog) with an unreleased 0.1.0 entry; its feature list was checked against the routes and pages in the code. |
| BR-09.5 | Documentation: `SECURITY.md`. | Complete | `SECURITY.md` committed: private vulnerability reporting, supported versions, testing rules and a summary of controls. Its links were checked. |
| BR-09.6 | README describing the implemented system, with genuine screenshots. | Complete | `README.md` rewritten around the implemented system and committed. Its 11 screenshots come from a real demo run (`npm run screenshots`). Test counts were re-run on 2026-12-01, and every relative link in all 26 Markdown files resolves (scripted check). |
| BR-09.7 | Architecture diagrams. | Implemented | `docs/architecture.md` (committed in `1cf987a`; Mermaid component, sequence and data-model diagrams). Updated 2026-12-01 for the Compose migrate service, the Origin check, `DEMO_MODE`, the SSE cap and the Events filters. Not independently reviewed. |
| BR-09.8 | API documentation. | Complete | `docs/openapi.json` matches a fresh `export-openapi` (diff on 2026-12-01, identical); `test_auth_and_http.py::test_openapi_schema_served_and_docs_ui_disabled`; written guide `docs/api.md` (committed in `94bbdaf`, updated 2026-12-01 for the Origin check, replay 403/503, `stream.busy` and salted pseudonyms). |
| BR-09.9 | Detection rule documentation (each rule's logic, thresholds, limitations). | Implemented | `docs/detection-rules.md` (committed in `19d0602`). Not re-checked against the code in this snapshot. |
| BR-09.10 | Threat model. | Implemented | `docs/threat-model.md` (committed in `889d736`; residual risks updated 2026-12-01 to record the fixes in `9c740d2`, `1b7effe`, `14457c6`, `7f7fc0c` and `432e7f0`). Not independently reviewed. |
| BR-09.11 | Security coverage matrix for 20 attack classes, each mapped to controls and tests. | Complete | `docs/security-coverage-matrix.md` (committed in `889d736`, updated 2026-12-01): 26 rows (the 20 assessed classes plus six more), each with controls, tests and limitations. All 65 cited tests exist (checked 2026-12-01) and the suites they belong to pass (272 pytest, 27 Vitest, 20 Playwright). Remaining test gaps are listed in its Gaps section. |
| BR-09.12 | Known limitations document. | Complete | `docs/known-limitations.md` committed, covering scope, data handling, live stream, operations, supply chain and verification gaps. |
| BR-09.13 | `.env.example` with variable names and safe placeholders only (also spec section 09). | Not started | File absent. Creating `.env.example` was blocked by a local permission rule that denies access to `.env*` files; it was not worked around. `scripts/setup_env.py` generates `.env`, and `docs/configuration.md` documents every variable. The owner can allow the file and it can then be added. |
| BR-09.14 | Docker configuration: multi-stage image, non-root user, read-only container, loopback-only ports, health check. | Complete | `Dockerfile`, `docker-compose.yml`, `.dockerignore`; recorded check 2026-11-30: image built, container healthy, migrations applied, uid 10001, unauthenticated API returns 401. Recorded check 2026-12-01 (Compose, after `7f7fc0c`): one-shot `migrate` exited 0, `app` healthy without owner credentials in its environment. |
| BR-10.1 | No credentials committed: `.env`, key files and local data are gitignored and untracked. | Complete | `.gitignore` (`.env`, `.env.*`, `*.pem`, `*.key`, `data/`); `git ls-files` checks on 2026-11-30 and 2026-12-01 found no `.env` or key files tracked. CI uses throwaway database passwords, labelled as such in `ci.yml`. |
| BR-10.2 | Secret scan of the working tree and full Git history before publishing. | Complete | Run on 2026-12-01 over the working tree and the full Git history: no tracked `.env`, key or credential files, and no token patterns (GitHub, AWS, Slack, Google, private keys) or hard-coded password or secret assignments outside fixtures and tests. Before the first push, at the owner's request, the 86 unpushed commits were rewritten to use the GitHub `users.noreply.github.com` address instead of a personal e-mail. Their content was unchanged (identical tree hash). |
| BR-11 | Security regression coverage: authentication, session cookies, CSRF, cross-origin and Host-header checks, rate limiting, security headers, XSS, SQL injection, path traversal, mass assignment, upload abuse, append-only audit and least-privilege database role. | Complete | `tests/integration/test_auth_and_http.py` (all, including `test_cross_origin_mutation_rejected` for other ports, schemes and `null`, and `test_same_origin_mutation_accepted`), `test_ingestion_api.py::test_hostile_content_is_stored_as_inert_text_and_secrets_redacted`, `::test_local_import_path_traversal_denied`, `::test_events_cursor_pagination_and_filters` (injection literal), `test_workflow_api.py::test_mass_assignment_and_invalid_patches_rejected`, `::test_search_treats_sql_wildcards_literally`, `test_database.py::test_runtime_role_has_least_privilege`, `::test_owner_cannot_bypass_append_only_trigger`; `tests/unit/test_security_regressions.py` (ReDoS, strict JSONL, line and row limits, hostile upload filenames, non-loopback refusal, `proxy_headers=False`, SPA fallback traversal); e2e/02-security.spec.ts (all); `components/components.test.tsx` "renders hostile titles as text, never as markup"; `api/client.test.ts` "encodes hostile values instead of splicing them into the URL". Remaining gaps: `docs/security-coverage-matrix.md` "Gaps". |
| BR-12 | v0.1.0 prepared locally: version set, changelog entry, annotated tag; nothing pushed without approval. | Complete | `VERSION = "0.1.0"` (API), `apps/dashboard/package.json` 0.1.0, Compose image `sentinel:0.1.0`, `CHANGELOG.md` 0.1.0 entry, and an annotated tag `v0.1.0` created locally on the final release-preparation commit. Nothing was pushed. |

---

## Spec release gates and deliverables

| ID | Requirement / acceptance criterion | Status | Evidence |
| --- | --- | --- | --- |
| SG-01 | Static quality gate: formatting, linting and type checks pass (spec section 10). | Complete | Recorded 2026-12-01: ruff and mypy --strict clean. Recorded 2026-11-30: ESLint clean; `tsc -b` passes inside the Docker production build |
| SG-02 | Unit and integration suite passes on a clean clone (spec section 10). | Complete | On a fresh clone (2026-12-01): 276 pytest tests passed, 27 Vitest tests passed, 20 Playwright tests passed, and lint, type checks and the build were clean. |
| SG-03 | End-to-end workflow passes from a freshly seeded environment, with failure and empty states visible (spec section 10). | Complete | `scripts/e2e_server.py` rebuilds the test database for each run; e2e/01-workflow.spec.ts step 1 (empty state); e2e/02-security.spec.ts (failure states) |
| SG-04 | Performance: record local machine specs and a reproducible benchmark procedure, with no invented numbers (spec section 10). | Complete | `scripts/benchmark_pipeline.py` plus `docs/benchmarking.md`, which records the machine specs, the procedure and four measured runs (9,912 events; about 830–880 events/s once warm), with caveats. Detection counts were identical across runs after the tie-break fix. |
| SG-05 | Health endpoints separate liveness from readiness and expose version, build SHA, worker status and queue depth without secrets (spec section 11). | Implemented | `services/api/sentinel_api/routers/system.py`; `test_auth_and_http.py::test_health_is_public_and_versioned` checks liveness and database readiness only. |
| SG-06 | Lockfiles and a lightweight software bill of materials (spec section 09). | In progress | `requirements.txt` (pinned, generated from `requirements.in`) and `apps/dashboard/package-lock.json` exist; no SBOM yet. |
| SG-07 | Architecture decision records for deviations from the spec (spec section 14). | In progress | `docs/adr/0001` to `0008` are committed (`8fa433b`) and cover the main design decisions; 0007 and 0008 were updated 2026-12-01. The naming and scope differences listed in "Where this repository differs from the spec's wording" in `docs/specification-summary.md` are not recorded as ADRs. |
| SG-08 | `CONTRIBUTING.md` (spec section 13 deliverables). | Complete | `CONTRIBUTING.md` committed: ground rules, setup, the CI-equivalent checks and conventions. |
| SG-09 | The specification itself in the repository as `docs/design-spec.pdf` (spec section 13). | Not started | Not committed; `docs/specification-summary.md` is a summary. Whether to publish the PDF is the owner's decision. |
| SG-10 | Failure scenarios from spec section 10: database restart during processing, and extreme cardinality. | Not started | The pipeline retries transient database errors (`services/runtime.py`, `_process_with_retry`), but no test restarts the database or uses very high-cardinality data. Interrupted imports, future timestamps, empty files and huge fields are covered under BR-04, ST-F01.5, BR-06 and ST-N03.2. |
| SG-11 | The `DEMO_MODE` setting has a defined effect (spec section 11: true for public showcase fixtures, false for owner data). | Complete | Commit `339b019`: with `DEMO_MODE=false`, `POST /api/v1/replay/start` is refused with 403 (`routers/ingest.py` `replay_start`); `test_workflow_api.py::test_replay_respects_demo_mode_and_storage_cap`. Documented in `docs/configuration.md`. The CLI `seed` command does not check it. |
| SG-12 | Tagged GitHub release (spec section 13). | Complete | The owner published the [v0.1.0 release](https://github.com/Christopher-Doyle/SENTINEL/releases/tag/v0.1.0) on 2026-12-01 from the `v0.1.0` tag (commit `3f4ece5`), with notes taken from `CHANGELOG.md`. It is marked Latest. |

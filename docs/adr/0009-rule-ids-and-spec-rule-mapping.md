# ADR 0009: Rule IDs ST-R001 to ST-R005 and the mapping of spec rules 01 to 06

Status: accepted (as implemented in `services/detector/sentinel_detector/rules.py`, `scoring.py`,
`services/api/sentinel_api/config.py`, `services/api/sentinel_api/services/workflow.py`
`ensure_rules`; records a difference listed in `docs/specification-summary.md`)

## Context

Section 8 of the design specification lists six numbered items under "Detection rules and
algorithms". Items 01 to 04 are detection behaviours (brute force, suspicious success, impossible
travel, process burst). Item 05 is the risk score and item 06 is a set of ingestion limits. The
spec's requirements also include ST-F09 (P1), an optional statistical baseline for event volume,
which has no number in that list. The spec's own requirement IDs use the prefixes `ST-F` and
`ST-N`.

Rules need stable identifiers: they are the primary key of the `rule` table, they are stored on
every detection (`detection.rule_id`, with `rule_version`) and in `rule_revision`, and they appear
in the UI, reports, golden tests and documentation.

## Decision

* Detection rules are identified as `ST-R001` to `ST-R005` (`rules.RULES`; `rule.id` is a
  `String(16)` primary key):

  | Rule ID | Spec item | Defaults that match the spec's wording |
  | --- | --- | --- |
  | ST-R001 | 01 Brute force | `threshold` 8, `window_seconds` 300, `suppress_seconds` 600; default severity high |
  | ST-R002 | 02 Suspicious success | `within_seconds` 120; default severity critical |
  | ST-R003 | 03 Impossible travel | `max_speed_kmh` 900, `synthetic_only` true |
  | ST-R004 | 04 Process burst | more than `threshold` 30 in `window_seconds` 60 |
  | ST-R005 | ST-F09 (P1) volume baseline | inserted disabled (`rules.DEFAULT_ENABLED`) |

* Spec item 05 (risk score) is not a rule. It is implemented as `scoring.compute_score`, applied
  to every detection, and `scoring.combine_incident_score`, applied to every incident. It has no
  `rule` row, cannot be disabled and has no parameters on the Rules page.
* Spec item 06 (ingestion limits) is not a rule. It is configuration in `Settings`
  (`config.py`): `BATCH_SIZE` (default and maximum 500), `MAX_QUEUE_EVENTS` (default 10,000),
  `RETENTION_DAYS` (default 30), with 429 when the import queue is full and 503 when the pipeline
  is saturated (`services/runtime.py`).
* The mapping is documented in [detection-rules.md](../detection-rules.md) and in the
  specification summary.

## Consequences

* Rule IDs are data, not only labels: renaming one would need a data migration of `rule`,
  `rule_revision` and `detection`, and an update of `tests/golden/expected_detections.json`.
* Readers of the spec have to translate "rule 01" to `ST-R001` and so on; the table above and
  the specification summary give the mapping.
* ST-R005 ships with the other rules but disabled, and it is not part of the golden expectations.
  It is evaluated over per-minute counts rather than an event window, so it cannot be dry-run
  (422).
* Ingestion limits are changed through environment variables and take effect when the process
  starts, not through the versioned rule workflow, so changes to them are not recorded in
  `rule_revision`.

## Alternatives considered

* **Number the rules 01 to 06 exactly as the spec does**: would give a risk score and a set of
  limits rule rows that never fire, and would leave ST-F09 without an ID.
* **Store ingestion limits in the `rule` table**: would make them tunable at run time, but
  `BATCH_SIZE` and `MAX_QUEUE_EVENTS` size the in-memory queues, which are created when the
  runtime starts (`Runtime.__init__`).

# Detection rules

SENTINEL ships five deterministic rules. Each rule is a pure function of an event window, a
validated configuration, the configured severity and a `RuleContext`
(`services/detector/sentinel_detector/rules.py`). Rules never touch storage; the API pipeline
(`services/api/sentinel_api/services/pipeline.py`) loads the window, runs the rules and persists
the returned `DetectionCandidate`s.

Detections are prioritisation heuristics. A detection or incident is not proof of compromise
and does not attribute activity to anyone (`scoring.SCORE_DISCLAIMER`).

## Common mechanics

### Configuration and validation

* Each rule declares `Param(name, kind, default, minimum, maximum, unit, description)`.
  `Rule.validate_config` rejects unknown parameters, wrong types (bools are not accepted as
  numbers), non-finite numbers and values outside `[minimum, maximum]`, then merges onto the
  defaults.
* The active configuration lives in the `rule` table (`config_json`, `severity`, `enabled`,
  `version`). Built-in rules are inserted on start-up by `workflow.ensure_rules` with their
  defaults; ST-R005 is inserted disabled (`rules.DEFAULT_ENABLED`).
* If a stored configuration fails validation, the pipeline logs a warning and uses the defaults
  (`pipeline.load_active_rules`).

### Scoring and severity (`services/detector/sentinel_detector/scoring.py`)

Detection score = base points for the rule's **configured** severity + evidence modifiers,
clamped to 0-100:

| Configured severity | Base points |
| --- | --- |
| low | 25 |
| medium | 50 |
| high | 70 |
| critical | 90 |

Severity bands (inclusive lower bound): critical 90-100, high 70-89, medium 40-69, low 0-39.
Final detection severity = the band of the score, but **never lower than the configured
severity** (`compute_score`). The stored `score_json` contains `total`, `severity`,
`severity_reason`, the list of `components` (`label`, `points`, `reason`) and the disclaimer.
Confidence is reported separately per rule and does not affect the score.

### Suppression and idempotency

* `RuleContext.existing_triggers[(rule_id, entity_key)]` holds trigger times of detections
  already stored (`pipeline.build_context`: detections of the enabled rules whose `window_end` is
  within +/- 1 day of the batch and whose actor or asset was seen in the batch, plus every
  ST-R005 detection in that range). A new trigger is suppressed if any existing trigger for the
  same key is strictly closer than the rule's suppression period in either direction, so
  evaluation is order-independent.
* ST-R002 and ST-R003 have no `suppress_seconds` parameter. Their keys include the triggering
  event's ID and use a fixed 1 s suppression, so they emit at most one detection per success or
  login event.
* Detection `fingerprint = sha256("detection|<rule_id>|<key>|<trigger_id>")` is unique in the
  database; re-evaluating an overlapping window inserts nothing new (`ON CONFLICT DO NOTHING`).
* Rules run in registry order, so ST-R001 runs before ST-R002 in the same batch
  (`run_event_rules`); ST-R001 candidates are appended to `ctx.prior_detections`.
* Evidence is capped at `MAX_EVIDENCE = 50` events per detection.
* A stored detection is flagged `is_demo` when any of its evidence events in the loaded rule
  window is a demo event, or when every event inserted by the triggering batch is a demo event
  (`pipeline.detect_and_correlate`). ST-R005 evidence is fetched separately from the rule window,
  so its flag usually follows the triggering batch.

### Event window loading (`pipeline.load_rule_window`)

Rules only run for batches that inserted at least one new event. For the batch time range
`[tmin, tmax]`:

* auth rules (ST-R001, ST-R002, ST-R003): `auth.success`/`auth.failure` events of the actors
  seen in the batch's newly inserted auth events, from `tmin - max(look-back of the enabled auth
  rules)` to `tmax + 15 min`;
* ST-R004: `process.start` events of the assets seen in the batch's newly inserted
  `process.start` events, from `tmin - look-back` to `tmax + look-back`;
* each query is limited to 50,000 rows (`MAX_RULE_WINDOW_EVENTS`), ordered by event time.

Look-backs: ST-R001 and ST-R004 `window_seconds + suppress_seconds`; ST-R002
`within_seconds + 900 s`; ST-R003 `max_gap_hours`; ST-R005 `baseline_minutes + 1` minutes.

### Privileged-account heuristic

`is_privileged(actor)` matches `^(root|admin|administrator|sa)$|admin|^svc[-_.]|[-_.]adm$`
(any name containing `admin`, service accounts like `svc-backup`, names ending `-adm`).

## ST-R001 - Repeated failed authentication

* **Purpose**: password guessing (MITRE ATT&CK T1110).
* **Input kinds**: `auth.failure` with both `actor` and `ip` present.
* **Entity key**: `actor=<actor>|ip=<ip>`.
* **Default severity**: high.

| Parameter | Type | Default | Min | Max | Unit |
| --- | --- | --- | --- | --- | --- |
| `threshold` | int | 8 | 2 | 1000 | events |
| `window_seconds` | int | 300 | 10 | 86400 | seconds |
| `suppress_seconds` | int | 600 | 0 | 86400 | seconds |

* **Trigger**: per (actor, ip), events are walked in time order with a sliding window of
  `window_seconds`; fires when the window holds `>= threshold` failures and the key is not
  suppressed. The triggering event is the last failure in the window.
* **Score components**: base; `Privileged account` +15; `Automated cadence` +10 when the
  window's failures span less than 60 s.
* **Confidence**: `min(0.95, 0.7 + 0.1 [span < 60 s] + 0.02 x (failures - threshold))`.
* **Evidence**: the failures in the window (last 50). `explanation.observed` =
  `failures`, `span_seconds`; plus `thresholds` and `trigger_event_id`.
* **False positives**: users repeatedly mistyping passwords, services retrying with an expired
  credential, many users behind one NAT address sharing an IP (still keyed per actor). Raise
  `threshold`, shorten `window_seconds`, or lengthen `suppress_seconds` to reduce repeats.

## ST-R002 - Successful login after password guessing

* **Purpose**: guessing may have succeeded (T1110 / T1078).
* **Input kinds**: `auth.success` with an actor, plus ST-R001 detections (from this batch or
  stored).
* **Entity key**: `actor=<actor>|success=<event id>` (one detection per success event).
* **Default severity**: critical.

| Parameter | Type | Default | Min | Max | Unit |
| --- | --- | --- | --- | --- | --- |
| `within_seconds` | int | 120 | 5 | 3600 | seconds |

* **Trigger**: a success for the same actor `0 <= delay <= within_seconds` after an ST-R001
  trigger time (`window_end`). The closest prior ST-R001 is used. The source IP does not have
  to match.
* **Score components**: base; `Same source IP` +5 when the success IP equals the ST-R001 IP;
  `Privileged account` +5.
* **Confidence**: 0.9 with same IP, otherwise 0.75.
* **Evidence**: the last 5 evidence events of the prior ST-R001 plus the success event.
  `explanation` records `delay_seconds`, `same_source_ip`, `related_rule: ST-R001` and
  `related_fingerprints` (the ST-R001 fingerprint).
* **False positives**: a legitimate user who finally types the right password after several
  failures; a different, legitimate login for the same account from another IP shortly after an
  attack. Inspect the `same_source_ip` observation.

## ST-R003 - Impossible travel (simulated coordinates)

* **Purpose**: successive logins implying physically implausible travel (T1078).
* **Input kinds**: `auth.success` with an actor and valid `data.geo.lat`/`data.geo.lon`
  (CSV columns `geo_lat`, `geo_lon`, `geo_label` are folded into `data.geo` during
  normalisation). SENTINEL performs **no IP geolocation**; coordinates must be supplied in the
  data, and by default only synthetic demo events are evaluated.
* **Entity key**: `actor=<actor>|login=<event id>`.
* **Default severity**: medium.

| Parameter | Type | Default | Min | Max | Unit |
| --- | --- | --- | --- | --- | --- |
| `max_speed_kmh` | float | 900.0 | 100 | 20000 | km/h |
| `min_distance_km` | float | 100.0 | 0 | 5000 | km |
| `max_gap_hours` | int | 12 | 1 | 168 | hours |
| `synthetic_only` | bool | true | - | - | - |

* **Trigger**: for each actor, consecutive pairs of geo-tagged successes (time order) with
  gap `<= max_gap_hours`; great-circle distance (haversine, Earth radius 6371.0088 km)
  `>= min_distance_km`; implied speed `> max_speed_kmh` (zero elapsed time counts as infinite
  speed). With `synthetic_only=true`, non-demo (imported) events are skipped.
* **Score components**: base; `Extreme speed` +15 when speed >= 5x threshold, otherwise
  `High speed` +10 when >= 2x; `Privileged account` +10.
* **Confidence**: 0.6 for demo events, 0.5 otherwise.
* **Evidence**: the two logins. `explanation.observed` = `distance_km`, `elapsed_minutes`,
  `implied_speed_kmh` (null if infinite), `from`/`to` coordinates and labels.
* **False positives**: VPN egress or proxies, shared accounts, coarse or wrong coordinates.
  Imported telemetry is ignored unless `synthetic_only` is set to false.

## ST-R004 - Anomalous process burst

* **Purpose**: bursts of process starts, e.g. discovery or scripting (T1059).
* **Input kinds**: `process.start` with an `asset`. Process name is taken from
  `data.process.name`, `data.process` (string) or `data.image`, basename, lower-cased.
* **Entity key**: `asset=<asset>`.
* **Default severity**: medium.

| Parameter | Type | Default | Min | Max | Unit |
| --- | --- | --- | --- | --- | --- |
| `threshold` | int | 30 | 2 | 10000 | events |
| `window_seconds` | int | 60 | 5 | 3600 | seconds |
| `suppress_seconds` | int | 600 | 0 | 86400 | seconds |

* **Trigger**: per asset, sliding window of `window_seconds`; fires when the window holds
  **strictly more than** `threshold` process starts and the asset is not suppressed.
* **Score components**: base; `Living-off-the-land binaries` `+min(20, 5 + lol_count // 2)` when
  any process in the window is in `LOLBINS` (`powershell.exe`, `pwsh`, `pwsh.exe`, `cmd.exe`,
  `certutil.exe`, `vssadmin.exe`, `wmic.exe`, `whoami.exe`, `net.exe`, `rundll32.exe`,
  `regsvr32.exe`, `mshta.exe`, `bitsadmin.exe`, `schtasks.exe`, `curl`, `wget`, `nc`);
  `Privileged account` +10 when the window's events that carry an actor all name the same,
  privileged actor (events without an actor are ignored).
* **Confidence**: 0.8 if LOLBins are present, otherwise 0.6.
* **Evidence**: the window's process starts (last 50). The detection's `actor` is set only if
  the window has exactly one actor. `explanation.observed` = `process_starts`, `span_seconds`,
  `distinct_processes`, `lolbins`, `actors` (first 10).
* **False positives**: software installs, builds, login scripts, management agents. Raise
  `threshold` or narrow `window_seconds`.

## ST-R005 - Event volume anomaly (statistical baseline)

* **Purpose**: operational anomaly in total event volume; no specific technique. Optional
  capability; **disabled by default**.
* **Input**: per-minute counts of **all** stored events (any kind, demo and imported together),
  computed in SQL with `date_trunc('minute', event_time)` (`pipeline.evaluate_volume`). Minutes
  with no events count as zero.
* **Entity key**: `global`. Detections have no actor/asset/IP.
* **Default severity**: low.

| Parameter | Type | Default | Min | Max | Unit |
| --- | --- | --- | --- | --- | --- |
| `baseline_minutes` | int | 30 | 5 | 1440 | minutes |
| `z_threshold` | float | 3.0 | 1.0 | 20.0 | sigma |
| `min_events` | int | 50 | 1 | 1,000,000 | events |
| `suppress_seconds` | int | 900 | 0 | 86400 | seconds |

* **Trigger**: per batch, buckets run from `tmin - (baseline_minutes + 1)` minutes to `tmax`
  (both truncated to the minute). For each bucket with at least `baseline_minutes` preceding
  buckets: `count >= min_events` and `z = (count - mean) / std >= z_threshold`, where mean and
  population standard deviation come from the preceding `baseline_minutes` buckets. If the
  variance is 0, `std = max(1, sqrt(mean))` (Poisson fallback).
* **Score components**: base; `Large deviation` +10 when `z >= 2 x z_threshold`.
* **Confidence**: 0.5.
* **Evidence**: the earliest 50 events (at most) of the anomalous minute.
  `explanation.observed` = `count`, `mean`, `std`, `z`. Fingerprint uses the minute start, so re-evaluation is idempotent.
* **False positives**: frequent. Imports and replays are themselves volume spikes. Dry-run is
  not available for this rule (422).

## Correlation into incidents

`pipeline.correlate_detection` and `lifecycle.correlates`:

* A new detection joins an existing incident when **all** hold:
  * incident status is active (`open`, `acknowledged`, `investigating`, `reopened`; not `resolved`);
  * incident `is_demo` equals the detection's `is_demo` (synthetic and imported data never mix);
  * the incident contains a detection with the same `actor` or the same `asset`;
  * `detection.window_start <= incident.last_seen + 30 min` and
    `detection.window_end >= incident.first_seen - 30 min` (`CORRELATION_WINDOW`).
  If several incidents match, the one with the latest `last_seen` is chosen (rows are locked
  `FOR UPDATE`). ST-R005 detections have no actor/asset and always open their own incident.
* Otherwise a new incident is created (status `open`, version 1).
* **Incident risk score** (`scoring.combine_incident_score`): strongest detection score
  + 5 x (number of distinct rules - 1), capped at 100.
* **Incident severity**: band of the risk score, but never lower than the highest detection
  severity. Incident title = title of the highest-scoring detection.
* Each attachment writes an `incident_action` (`created` or `detection_added`, actor `system`),
  plus `severity_changed` when severity moves; existing incidents get `version + 1` and an
  `incident.updated` stream event.

Incident lifecycle (`lifecycle.TRANSITIONS`): `open -> acknowledged -> investigating -> resolved
-> reopened -> investigating`. Resolving needs a `resolution` (`true_positive`,
`false_positive`, `benign`, `duplicate`) and a note; reopening needs a note.

## Tuning on the Rules page

`apps/dashboard/src/pages/Rules.tsx`, API in [api.md](api.md#rules).

* **Edit**: enable/disable, severity, and each parameter (the form shows the declared range and
  default). Saving calls `PUT /api/v1/rules/{id}` with the loaded `version`; the server merges the
  supplied parameters into the stored configuration, re-validates (422 on an invalid value),
  rejects no-op changes (400), and on a version mismatch returns 409 (the page shows a conflict
  notice). Each save increments `rule.version`, appends a `rule_revision` row with
  `changed_by` and the optional note, writes `audit_log` `rule.updated` and publishes
  `rule.updated`. New detections record the `rule_version` that produced them; existing
  detections are not re-evaluated.
* **Dry run**: `POST /api/v1/rules/{id}/dry-run` evaluates the proposed config/severity without
  storing anything. The page uses the default sample: the `full-demo` scenario, seed 42,
  generated with its 30-minute timeline ending now, with a fresh context (no suppression by
  stored detections). The API also supports `sample: "recent"`: the actors and assets seen in the hour before the latest
  stored event (up to 5,000 of each), whose events are loaded as in `load_rule_window` with the
  rule's look-back. For ST-R002 the stored ST-R001 config and severity are run first on the same
  sample so priors exist. ST-R005 cannot be dry-run (422).
* **Restore defaults**: a client-side action that resets the form to the declared defaults and
  default severity; it takes effect only when saved, which creates a new revision.
* **Revision history**: the page lists all revisions, newest first.

## What the synthetic scenarios exercise

`services/detector/sentinel_detector/synthetic.py`; expected results pinned in
`tests/golden/expected_detections.json` (seed 42). Identities are fabricated, IPs are from RFC 5737
ranges and coordinates are simulated. The seed changes only background noise and jitter; the
attack structure is fixed. Scenario timelines are 30 minutes.

| Scenario | Content | Expected detections (default rules, seed 42) |
| --- | --- | --- |
| `baseline` | 6 users: one login each from their usual location, a benign process start every 20-60 s, 4-8 internal connections; 2-4 benign failed logins then a success for two users; server heartbeats every 5 minutes | None (exercises below-threshold failures and non-bursty process activity) |
| `credential-attack` | baseline + 12 failures against `liam.chen` from 203.0.113.66 about 6 s apart, success 40 s after the last failure from the same IP with Frankfurt coordinates, then 6 discovery processes on `vpn-gw-01` | ST-R001 (high, 80: +10 automated cadence), ST-R002 (critical, 95: +5 same IP), ST-R003 (medium, 65: +15 extreme speed, Johannesburg -> Frankfurt) correlated into one critical incident with risk 100 |
| `process-burst` | baseline + 40 process starts on `ws-lab-07` about 1.1 s apart, mostly discovery/scripting tools | ST-R004 (medium, 63, LOLBin modifier), one medium incident |
| `full-demo` | baseline + credential attack + a slower campaign of 9 failures 25 s apart against `sofia.reyes` from 198.51.100.23 (never succeeds) + the process burst | The above, plus a second ST-R001 (high, 70, no cadence modifier) in its own incident; 3 incidents total |

ST-R005 is disabled by default and is not part of the golden expectations.

Replaying the same scenario and seed again produces duplicates only: synthetic fingerprints are
derived from `"<scenario>:<seed>:<index>"`, independent of the replay start time (see
[ADR 0005](adr/0005-deterministic-synthetic-data-and-fingerprint-dedupe.md)). Purge demo data
first to replay it as new.

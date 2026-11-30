# ADR 0005: Deterministic seeded synthetic data and fingerprint deduplication

Status: accepted (as implemented in `services/detector/sentinel_detector/synthetic.py`,
`normalise.py`, `services/api/sentinel_api/services/pipeline.py`)

## Context

The project must be demonstrable without real telemetry: no real hosts, identities or logs.
Demos and tests need repeatable results. Imports and replays can be interrupted and retried,
and the same file may be imported more than once.

## Decision

* Synthetic scenarios (`baseline`, `credential-attack`, `process-burst`, `full-demo`) are
  generated from a seed with an independent `random.Random(f"{seed}:{part}")` per scenario part.
  The attack structure is fixed; the seed only varies benign noise and timing jitter. Identities
  are fabricated, IPs come from RFC 5737 documentation ranges, coordinates are labelled
  "(simulated)", and every record has `data.simulated = true`. Synthetic data is flagged
  `is_demo` on sources, events, detections and incidents.
* Every event gets a `fingerprint` (unique column):
  * synthetic: `sha256("v1|synthetic|<scenario>:<seed>:<index>")`;
  * imported with `event_id`: `sha256("v1|<source_kind>|id|<event_id>")`;
  * otherwise: SHA-256 of the canonical normalised content.
  Inserts use `ON CONFLICT (fingerprint) DO NOTHING`; detections have their own fingerprint.
* Fixture snapshots in `fixtures/replay/` are regenerated with `scripts/generate_fixtures.py`.

## Consequences

* Same scenario + seed gives the same detections and scores, which golden tests pin.
* Re-importing a file or re-running an interrupted import is safe: duplicates are counted, not
  stored.
* Replaying the same scenario and seed a second time (or after `cli seed`) stores nothing new,
  because the dedupe key ignores the replay start time. Purge demo data or change the seed to get
  fresh events.
* Content-hash dedupe treats two genuinely distinct but identical records (same time, kind,
  actor, asset, IP, data) as one event.
* Demo and imported data are never mixed in one incident (correlation requires equal `is_demo`).

## Alternatives considered

* **Random (unseeded) generation**: livelier demos but no reproducible tests.
* **Recorded real-world datasets**: privacy and licensing risk; conflicts with the
  synthetic-only rule.
* **Dedupe by raw-bytes hash only**: whitespace or key-order differences would defeat it; the
  raw hash is kept separately as tamper evidence instead.

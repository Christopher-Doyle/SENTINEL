# ADR 0004: Explainable rule-based detection and additive scoring

Status: accepted (as implemented in `services/detector/sentinel_detector/rules.py`,
`scoring.py`, `lifecycle.py`)

## Context

SENTINEL is meant for learning and triage practice. Analysts need to see exactly why a
detection fired and why it received its severity, results must be reproducible for golden
tests, and there is no labelled training data. Synthetic scenarios have a fixed attack
structure that tests can pin.

## Decision

* Detection logic is a small set of deterministic rules (ST-R001..ST-R005) implemented as pure
  functions over an event window, with parameters declared with types, defaults and bounds.
  The only statistical rule (ST-R005, z-score over a per-minute baseline) is disabled by default.
* Scores are additive: base points from the configured severity (low 25, medium 50, high 70,
  critical 90) plus named modifiers (e.g. privileged account, automated cadence, LOLBins,
  extreme speed), capped at 100. Severity is the score band but never below the configured
  severity. Every detection stores its components, reasons, thresholds and observed values.
* Incident risk = strongest detection + 5 per additional distinct rule (cap 100); severity never
  below the highest member detection.
* Rule configuration is versioned (`rule_revision`), changes are validated against declared
  bounds, and a dry-run evaluates proposed thresholds without persisting anything.
* All scores carry a disclaimer that they are heuristics, not proof of compromise.

## Consequences

* Every number shown in the UI and reports can be traced to a rule, threshold and modifier.
* Golden tests (`tests/golden/expected_detections.json`) can assert exact scores per scenario.
* Coverage is limited to what the rules encode; novel behaviour is missed, and thresholds need
  manual tuning per environment.
* Modifier weights are judgement calls, not calibrated probabilities. Confidence values are
  fixed per-rule heuristics.

## Alternatives considered

* **Machine-learning anomaly detection**: needs training data and produces scores that are hard
  to explain or pin in tests.
* **Sigma / external rule engines**: richer ecosystem, but adds a dependency and a translation
  layer for a five-rule lab.
* **Multiplicative or Bayesian scoring**: harder to explain line by line.

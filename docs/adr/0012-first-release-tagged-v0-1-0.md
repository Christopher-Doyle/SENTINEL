# ADR 0012: First public release tagged v0.1.0 rather than v1.0.0

Status: accepted (as implemented in `services/api/sentinel_api/config.py` `VERSION`,
`pyproject.toml`, `apps/dashboard/package.json`, `docker-compose.yml`, `CHANGELOG.md` and the
`v0.1.0` Git tag; records a difference listed in `docs/specification-summary.md`)

## Context

The design specification says that P0 items are required before v1.0.0. The owner's brief for
this repository sets the first public tag to v0.1.0. The project follows Semantic Versioning
(`CHANGELOG.md`), under which a 0.y.z version signals that the public interface may still change.

## Decision

* The first public release is version 0.1.0, tagged `v0.1.0` and recorded in `CHANGELOG.md` as
  `[0.1.0] - 2026-12-01`.
* The version string is set in `services/api/sentinel_api/config.py` (`VERSION = "0.1.0"`),
  `pyproject.toml`, `apps/dashboard/package.json` and the Compose image tag `sentinel:0.1.0`.
* The status of each P0 and P1 requirement is tracked in `REQUIREMENTS_TRACKER.md`, independently
  of the version number. This ADR records the difference in numbering only; it sets no criteria
  for v1.0.0 beyond the spec's own P0 gate.

## Consequences

* The version number does not claim that every P0 item is complete; the requirements tracker is
  the place to check.
* The version appears at run time: in `GET /health` and `GET /health/ready`, in
  `GET /api/v1/system`, in the OpenAPI document and in every exported report's `generator` field
  (`SENTINEL 0.1.0`).
* The dashboard sidebar also displays the version.
* A release must update the version in each place listed above; no script or test in the
  repository checks that they agree.

## Alternatives considered

* **Tag the first release v1.0.0**: matches the spec's wording, but the owner's brief chose
  v0.1.0 for the first public tag.
* **Hold the first release until every P0 item is verified**: not chosen; the requirements
  tracker records which items remain open instead.

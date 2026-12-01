# Changelog

All notable changes to SENTINEL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Dependency updates from Dependabot, each merged after its CI run:
  - SQLAlchemy 2.0.58 to 2.1.9. One type annotation was removed so `mypy --strict` passes on both.
  - The runtime image moves from `python:3.12-slim` to `python:3.15-slim`.
  - GitHub Actions: `checkout`, `setup-python`, `setup-node` and `upload-artifact` move to v7.
  - Dashboard: `@testing-library/jest-dom` 8 and `@types/node` 26.
- The dashboard builds on Node 26 LTS in the image and in CI. Dependabot's Node 25 proposal was
  declined because Node 25 reached end of life on 2026-06-01.
- CI runs the backend job on Python 3.12, the oldest supported version, and 3.15, the version the
  image ships.
- Dependabot skips TypeScript 7, which typescript-eslint does not support yet, and odd-numbered
  Node images.

### Fixed

- The end-to-end workflow test waits for the filtered incident list before reading it, which
  removes an intermittent failure.

## [0.1.0] - 2026-12-01

The first release: a local-first, explainable security monitoring lab for synthetic and explicitly
authorised telemetry.

### Added

- **Ingestion**
  - JSONL and CSV import, by upload or from a configured local folder. Imports require explicit
    consent that the data is authorised.
  - Validation against the published event schema (`packages/event-schema`).
  - Normalisation, secret redaction, fingerprint deduplication and provenance for every event.
  - Strict JSON parsing, plus size, depth, row and binary-content limits.
- **Synthetic telemetry**
  - Deterministic scenarios generated from a seed, using fabricated identities and RFC 5737
    addresses, and labelled as synthetic throughout the UI and reports.
  - Idempotent replay, and a purge for demo data.
- **Detection**
  - Five explainable rules:
    - ST-R001: brute force.
    - ST-R002: successful login after password guessing.
    - ST-R003: impossible travel, using simulated coordinates.
    - ST-R004: process burst.
    - ST-R005: volume anomaly, disabled by default.
  - Each detection records its thresholds, observed values, score components and evidence.
  - Rule configuration is editable, with validation, versioning and a dry-run preview.
- **Incidents**
  - Detections are correlated into incidents within a 30-minute window.
  - A lifecycle with audited transitions, assignee, notes and a timeline.
- **Reports**
  - Markdown and JSON incident reports.
  - Optional masking with keyed pseudonyms.
  - Escaped and defanged Markdown, so hostile log content stays inert text.
- **Live updates**
  - Server-sent events backed by an outbox table, with resync, a session recheck and a connection
    cap.
- **Dashboard**
  - React and TypeScript, dark SOC theme, responsive and keyboard accessible.
  - Pages: overview, events, detections, incidents, rules, data sources, reports and system. The
    audit trail is shown on the system page and in each incident.
  - Every chart has a table alternative.
- **Security**
  - Owner token exchanged for a server-side session (HttpOnly, SameSite=Strict cookie).
  - CSRF double-submit token plus a strict same-origin check.
  - Rate limits on sign-in, mutations and imports.
  - Strict Content Security Policy and other hardening headers.
  - Loopback binding by default.
  - A least-privilege runtime database role.
  - An append-only audit log enforced by triggers.
  - A security coverage matrix for 26 attack classes, with regression tests.
- **Packaging and tooling**
  - Multi-stage Docker image running as non-root.
  - Compose stack with a one-shot migration container.
  - `scripts/bootstrap.py` for local setup.
  - GitHub Actions CI covering lint, types, unit, integration, end-to-end, build and audit.
  - Dependabot.
  - Screenshot capture and a pipeline benchmark.
- **Documentation**
  - Architecture, API (with OpenAPI), configuration, detection rules, threat model, ADRs 0001–0008,
    known limitations, benchmarking, a requirements tracker, a security policy and a contributing
    guide.

### Fixed during release preparation

- Rules break timestamp ties by content fingerprint rather than random event ID, so identical
  input always produces identical detections.
- Markdown reports escape `@`, so e-mail addresses and `mailto:`/`xmpp:` values cannot become links.

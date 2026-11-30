# Changelog

All notable changes to SENTINEL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - unreleased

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

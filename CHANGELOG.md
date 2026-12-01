# Changelog

All notable changes to SENTINEL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-01

The first stable release. The dashboard is redesigned, every remaining requirement that can be
tested automatically now has a test, and the release ships with an SBOM and the design
specification.

### Added

- Page transitions: moving between pages cross-fades the content, slides the navigation marker
  and updates the breadcrumb using the View Transitions API. Browsers without it, and anyone who
  asks for reduced motion, get instant navigation.
- Icons that change state (the theme switch, live follow) blur out and back in.
- `scripts/generate_sbom.py` writes a CycloneDX 1.6 SBOM to `docs/sbom.cdx.json` from the pinned
  requirements and the dashboard lockfile, using only the standard library. CI fails when it is
  out of date.
- `docs/design-spec.pdf`, the design specification the requirements are traced to.
- ADRs 0009 to 0013 record where the code departs from the specification's wording and why this
  release is 1.0.0.
- Backend tests (276 to 320):
  - event time and source filters;
  - the volume anomaly rule when enabled;
  - no outbound network connections, checked at run time and statically;
  - loopback-only port publishing;
  - batching, backpressure and the 429 and 503 overload responses;
  - recovery from database connection loss;
  - crash and restart recovery;
  - 20,000-actor cardinality;
  - health endpoints that expose no secrets;
  - version strings that agree everywhere.
- End-to-end tests (20 to 33):
  - rule validation, dry run, disable and re-enable;
  - every overview panel and its table alternative;
  - a live update arriving over the event stream without a reload;
  - axe on every page in the light theme, with WCAG 2.2 AA rules now included;
  - the typed purge confirmation.

### Changed

- New visual design:
  - Every colour is defined in OKLCH, with the severity hues at one shared lightness so none
    looks louder than its rank.
  - Panels are frosted glass on a soft ambient light field, and the sidebar is fluted glass.
  - Borders are translucent, so they pick up whatever sits behind them.
  - The field warms while urgent incidents are open.
- New typefaces, bundled locally and served without a CDN:
  - Mona Sans, set wide, for titles; Mona Sans at normal and narrow widths for subtitles and
    labels.
  - Atkinson Hyperlegible Next for body text.
  - Martian Mono for data.
- Plainer interface text: meta lines without middle dots, links named for where they go
  ("View all incidents") instead of trailing arrows.
- The sidebar shows the version from `package.json` instead of a hard-coded string.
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

- Restart recovery now deletes the upload copies of imports it marks interrupted, which were
  previously left in `uploads/`.
- Light-theme contrast: the live indicator and severity badges now meet 4.5:1 everywhere axe
  checks them.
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

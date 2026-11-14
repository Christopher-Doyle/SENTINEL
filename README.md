<div align="center">

# SENTINEL

### Explainable threat detection from logs to investigation.

**Cybersecurity · Python · FastAPI · PostgreSQL · React**

![Status](https://img.shields.io/badge/status-planned%20%7C%20Dec%202026-64748b?style=flat-square) ![Focus](https://img.shields.io/badge/focus-sentinel-14b8a6?style=flat-square) ![Budget](https://img.shields.io/badge/software%20budget-R0-16a34a?style=flat-square)

[Overview](#overview) · [Features](#planned-capabilities) · [Architecture](#architecture) · [Data & APIs](#data-model-and-api-contract) · [Roadmap](#roadmap)

</div>

---

## Overview

SENTINEL is a defensive security-monitoring platform for authorised environments. It ingests security events, normalises them, applies explainable detection rules and groups related findings into incidents. The goal is to demonstrate a complete **detect → investigate → respond** workflow using synthetic data and clearly documented detection logic.


---

## Project status

> **Planned · December 2026** — This repository currently contains the product blueprint and planned implementation. Features, security controls, APIs, tests, and performance targets described below are **design goals, not claims of implemented functionality**. Demo links, screenshots and benchmarks will be added only after verification.

## Design principles

- **Local-first and cost-aware:** development should be possible with free/open-source tooling and without paid API subscriptions.
- **Secure by default:** least privilege, explicit trust boundaries, secret redaction, and safe defaults.
- **Reliable by design:** predictable state transitions, useful error messages, idempotent operations where applicable, and observable failures.
- **Honest engineering:** reproducible demos and tests; no fabricated measurements or feature-complete badges.
- **Accessible interfaces:** responsive layouts, keyboard navigation, legible contrast and helpful empty states.


## Planned capabilities

| Capability | Intended behaviour |
| --- | --- |
| Log ingestion | Read local fixtures and supported, explicitly configured log sources |
| Normalisation | Convert events to a versioned common schema |
| Detection rules | Identify repeated authentication failures and other suspicious patterns |
| Correlation | Group related alerts into incidents with supporting events |
| Triage console | Investigate severity, rule rationale and evidence timelines |
| Alert lifecycle | Acknowledge, investigate, resolve and document false positives |
| Detection tuning | Adjustable thresholds and suppression windows with audit trails |
| Demo mode | Reproducible scenarios built from synthetic security logs |

## Architecture

The diagram below is a **target architecture** and may evolve through documented architecture decision records (ADRs).

```mermaid
flowchart LR
    S[Authorised logs or fixtures] --> I[Ingestion adapters]
    I --> V[Validation and normalisation]
    V --> Q[Bounded event queue]
    Q --> D[Rule engine]
    D --> C[Correlation and deduplication]
    C --> DB[(PostgreSQL)]
    DB --> API[Read API]
    API --> UI[Analyst dashboard]
    C --> A[Local alert sink]
```

### Core workflow

1. An approved source or test fixture delivers a timestamped event.
2. The ingestion layer validates schema, drops malformed payloads safely and assigns a stable event ID.
3. Normalised events are deduplicated and stored with provenance.
4. Rules evaluate time windows and emit a finding with a rule ID and matched-event references.
5. Findings are grouped into incidents using deterministic correlation keys.
6. Analysts see severity, evidence, affected entities, current state and explanations.
7. Triage actions and rule changes are recorded in an audit trail.

### Proposed technology stack

| Layer | Proposed choice | Rationale |
| --- | --- | --- |
| Backend | Python + FastAPI | Efficient event-processing APIs |
| Database | PostgreSQL | Structured evidence and relational incident views |
| Frontend | React + TypeScript | Responsive analyst workflows |
| Ingestion | Python adapters + bounded queues | Testable and backpressure-aware |
| Deployment | Docker Compose for local development | Reproducible multi-service setup |
| Tests | Pytest, Vitest, Playwright | Replayable detections and UI validation |

## Data model and API contract

The following are **draft entities and endpoint shapes** to guide implementation. They are not deployed APIs.

### Primary data entities

- `sources`: `id`, `name`, `source_type`, `enabled`, `last_seen_at`
- `events`: `id`, `source_id`, `occurred_at`, `received_at`, `actor`, `action`, `outcome`, `raw_ref`
- `rules`: `id`, `version`, `name`, `severity`, `conditions_json`, `enabled`
- `findings`: `id`, `rule_id`, `rule_version`, `event_ids`, `confidence`, `created_at`
- `incidents`: `id`, `correlation_key`, `severity`, `status`, `opened_at`, `closed_at`
- `incident_events`: links incidents, findings and raw evidence
- `audit_events`: actor, action, subject and timestamp

### Planned HTTP interface

```http
POST /api/v1/events/ingest       # authenticated; source-scoped
GET  /api/v1/events
GET  /api/v1/findings
GET  /api/v1/incidents
GET  /api/v1/incidents/{id}
PATCH /api/v1/incidents/{id}
GET  /api/v1/rules
```

Ingestion must enforce size limits, source authentication, rate limits and idempotent event IDs.

## Security and privacy

SENTINEL is **defensive-only**. Do not collect data from systems without permission. The default demo uses synthetic logs, not real personal credentials. Avoid storing passwords, session tokens or unnecessary personal data. Apply RBAC to analyst actions, safe retention policies, restricted database credentials and immutable audit records. Rules are evaluated against validated event fields; no arbitrary code execution from rule definitions.

## User journey

**Planned local workflow (after implementation):** start the database, API and UI; import a bundled synthetic authentication-log fixture; open the detection dashboard; inspect a triggered brute-force finding; review supporting events; acknowledge or close the incident; replay the fixture to verify deduplication. Exact validated commands will accompany the first implementation release.

## Expected repository structure

```text
sentinel/
├── apps/dashboard/           # Analyst console
├── services/api/             # Incidents, rules and events API
├── services/detection/       # Rule evaluation and correlation
├── services/ingestion/       # Adapters and normalisation
├── fixtures/                 # Synthetic sample events
├── tests/                    # Detection replay and E2E tests
├── docs/                     # Rules, schema and threat model
├── .github/workflows/
└── README.md
```

## Definition of done — first working release

- A deterministic synthetic fixture can be imported twice without duplicate events.
- A defined failed-login scenario produces the expected finding and severity.
- The dashboard displays the supporting evidence and detection rationale.
- An incident can transition through valid triage states, with an audit record.
- Malformed, unauthorised and oversized ingestion payloads are rejected.
- The entire demonstration works offline after local setup.


## Engineering standards

| Area | Standard |
| --- | --- |
| Version control | Small, descriptive commits to `main` during solo development |
| Quality | Linting, formatting, type checks, unit tests and integration tests |
| Documentation | Architecture decisions, API examples, threat model and setup instructions |
| Security | No credentials in Git; dependency review; input validation; least-privilege defaults |
| Demos | Clearly labelled synthetic/fixture data where used; no misleading production claims |
| Budget | R0 target for tools and service subscriptions; cloud deployment is optional |

## Roadmap

- [ ] **Foundation:** repository structure, developer setup, linting and CI
- [ ] **Core:** implement the primary workflow end-to-end with deterministic fixtures
- [ ] **Reliability:** input validation, state/error handling, security controls and automated tests
- [ ] **Experience:** responsive dashboard, accessibility and understandable feedback
- [ ] **Release:** documented local demo, screenshots, reproducible test results and v0.1.0 tag

## Contributing

This is initially a solo portfolio project. Suggestions and thoughtful issues are welcome once development begins. Before opening a pull request, explain the problem, proposed change, tests and any security impact.

## Maintainer

Built by **[Christopher Doyle](https://github.com/Christopher-Doyle)** as part of a four-project December 2026 engineering portfolio series.

## Licence

A licence has **not yet been selected**. Until a licence file is added, please do not assume permission to reuse or redistribute the code. The README and project plan are provided for viewing.

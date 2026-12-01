<div align="center">

# SENTINEL

### Explainable threat detection, from raw telemetry to a closed incident

A local-first security monitoring lab. It ingests authorised telemetry, runs transparent detection
rules, correlates findings into incidents and supports the analyst workflow through to a masked report.

[![CI](https://github.com/Christopher-Doyle/SENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/Christopher-Doyle/SENTINEL/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-14a396?style=flat-square)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab?style=flat-square)
![Node 22+](https://img.shields.io/badge/node-22%2B-5fa04e?style=flat-square)
![PostgreSQL 16](https://img.shields.io/badge/postgresql-16-336791?style=flat-square)

[What it does](#what-it-does) · [Screenshots](#screenshots) · [Quick start](#quick-start) ·
[Demo walkthrough](#demo-walkthrough) · [Detection methodology](#detection-methodology) ·
[Architecture](#architecture) · [Testing](#testing) · [Security](#security) · [Limitations](#limitations)

</div>

![SENTINEL overview: KPI band, signal trace with detections stacked by severity, recent incidents](docs/screenshots/01-overview.png)

> **All data shown is synthetic.** The demo generates fabricated identities and RFC 5737
> documentation IP addresses. Nothing in the screenshots or the bundled fixtures is a real attack,
> person or network. SENTINEL is a defensive lab and portfolio project, not a commercial or
> enterprise security product.

## Why this exists

Many security dashboards show an alert and leave the analyst to work out *why* it fired. SENTINEL
is built around the opposite idea: **every finding shows its working**. A finding shows:
- the observed values beside the rule thresholds that version of the rule used
- how each point of the risk score was earned
- the exact evidence events behind it
- a confidence statement that is explicitly *not* a probability of compromise

The project shows the engineering a small, honest detection pipeline needs:
- strict parsing of hostile input
- idempotent ingestion
- explainable scoring
- auditable incident state
- live updates
- a security posture matched to the threat model

## What it does

| Area | What is implemented |
|---|---|
| **Ingestion** | JSONL and CSV imports (upload or a configured local folder), plus a seeded synthetic replay engine. Input is validated and normalised into a versioned envelope ([JSON Schema](packages/event-schema/event.schema.json)). Unicode identifiers are NFKC-folded, secret-like values are redacted, duplicates are fingerprinted, and malformed rows are quarantined with reasons. Per-file, per-line and per-queue limits apply. |
| **Detection** | Five rules: repeated failed authentication, successful login after password guessing, simulated impossible travel, anomalous process burst, and an event-volume baseline (off by default). Thresholds are versioned and every detection records the rule version that produced it. |
| **Correlation** | Detections that share an actor or asset within a 30-minute window become one incident. Incident risk is the strongest detection plus a transparent bonus for correlated rules. |
| **Incident workflow** | Open → Acknowledged → Investigating → Resolved (with resolution and note) → Reopen. Changes use optimistic versioning and an append-only audit trail enforced by database triggers. Analysts can assign incidents, add notes and see a timeline. |
| **Live monitoring** | Server-Sent Events from an outbox table, with cursor replay and resync. The dashboard refreshes affected views and shows connection state. |
| **Reports** | Markdown or JSON per incident. Identifiers are masked by default with per-install keyed pseudonyms, and hostile content is escaped and defanged. Every export is audited. |
| **Rule tuning** | Edit thresholds within enforced bounds, dry-run a change against the seeded demo before saving, restore defaults, and view the revision history. |
| **Operations** | Readiness and pipeline counters, effective limits, a filterable audit log, retention maintenance and typed-confirmation purge. |

## Screenshots

All of these come from a real run, captured by `npm run screenshots`. The script replays the seeded
demo on a disposable database, imports the bundled samples and takes the critical incident into
investigation.

| | |
|---|---|
| ![Incident investigation](docs/screenshots/02-incident-investigation.png) **Incident investigation:** lifecycle stepper, correlated detections with thresholds and score breakdown, risk composition, entities and timeline. | ![Detection evidence](docs/screenshots/03-detection-evidence.png) **Evidence:** the exact events behind a detection. Each opens the normalised record and the redacted raw input. |
| ![Incidents](docs/screenshots/04-incidents.png) **Incidents:** search, status, severity and origin filters; synthetic data is always tagged. | ![Live events](docs/screenshots/05-live-events.png) **Live events:** normalised telemetry with live follow, time-range, source, IP and kind filters. |
| ![Detection rules](docs/screenshots/06-detection-rules.png) **Detection rules:** bounded parameters, dry run, versioned revisions. | ![Data sources](docs/screenshots/07-data-sources.png) **Data sources:** seeded replay, consent-gated imports and per-row rejection reasons. |
| ![Report](docs/screenshots/08-report.png) **Reports:** masked Markdown or JSON export. | ![System health](docs/screenshots/09-system-health.png) **System health:** readiness, counters, limits and the append-only audit log. |

<p align="center"><img src="docs/screenshots/10-mobile-overview.png" width="260" alt="Overview on a 390px-wide phone"></p>

**Interface design.**
- **Glass and light.** Panels are frosted glass over a soft light field, and the sidebar is fluted
  glass. The field warms while urgent incidents are open.
- **Colour.** Every colour is an OKLCH value with a translucent border. The severity hues share one
  lightness, so a badge's colour never makes it look more or less urgent than its rank.
- **Type.** Titles are set in wide Mona Sans and body text in Atkinson Hyperlegible Next. Data
  is in condensed Martian Mono. All three are bundled with the app, with no font CDN.
- **Motion.** Moving between pages cross-fades the content and slides the navigation marker.
  Changing icons blur from one to the next. `prefers-reduced-motion` turns all of it off.
- **Both themes are tested.** Axe checks every page in each theme against WCAG 2.2 AA.

## Quick start

**Requirements:** Python 3.12+, Node.js 22+, and Docker (for PostgreSQL 16). Everything binds to
`127.0.0.1`. No paid services or outbound network calls are involved at runtime.

### Option A: containers

```powershell
python scripts/setup_env.py      # writes a gitignored .env with random secrets; prints your sign-in token once
docker compose up -d --build     # db -> one-shot migrate -> app
```

Open <http://127.0.0.1:8740> and sign in with the printed token. It is also stored in `.env` as
`SENTINEL_ACCESS_TOKEN`.

### Option B: local development

```powershell
python scripts/bootstrap.py                     # .venv, pinned requirements, npm ci, .env
docker compose up -d db                         # PostgreSQL 16 on 127.0.0.1:5433
.venv\Scripts\python -m sentinel_api.cli migrate
cd apps/dashboard; npm run build; cd ../..
.venv\Scripts\python -m sentinel_api.main       # API + dashboard on http://127.0.0.1:8740
```

For frontend work, run `npm run dev` in `apps/dashboard`. Vite proxies `/api` to the running API.
Every setting is described in [docs/configuration.md](docs/configuration.md).

## Demo walkthrough

1. Sign in. On an empty install the overview offers **Run demo replay**. It replays the *Full SOC
   demonstration* scenario (seed 42): about 30 minutes of normal activity, two password-guessing
   campaigns (one of which then succeeds), simulated impossible travel and a process burst.
2. Watch the overview and live events update as the replay streams in.
3. Under **Data sources**, tick the authorisation box and import `sample-auth.jsonl`. Its deliberately
   malformed rows appear under the import's rejected rows, each with a reason.
4. Open **Incidents** and choose *Successful login for liam.chen after password guessing* (critical).
   Expand a detection's evidence and open an event to compare the normalised and raw records.
5. Acknowledge, assign (`analyst.one`), start investigating, then resolve as *true positive* with a
   note. The stepper, timeline and sidebar count update live.
6. Choose **Export report** to preview and download the masked Markdown report.
7. Open **System health**. The audit log shows each action you took.

Replaying the same scenario and seed again is idempotent: duplicates are skipped and the event
total does not change.

## Detection methodology

| Rule | Fires when (defaults) | Base severity |
|---|---|---|
| ST-R001 Repeated failed authentication | ≥ 8 failures for one actor from one IP within 300 s | High |
| ST-R002 Successful login after password guessing | A success follows an ST-R001 pattern for the same actor and IP within 120 s | Critical |
| ST-R003 Impossible travel (simulated coordinates) | Consecutive successful logins ≥ 100 km apart imply > 900 km/h (demo events only, by default) | Medium |
| ST-R004 Anomalous process burst | > 30 process starts on one asset within 60 s | Medium |
| ST-R005 Event volume anomaly | A minute's volume is ≥ 3σ above the 30-minute baseline (disabled by default) | Low |

Scores are transparent sums. Each starts from the rule's base severity, and named adjustments are
added, such as "+10 Automated cadence: 8 failures within 43 s". The severity band follows from the
score. Incident risk is the strongest detection plus +5 for each additional correlated rule, capped
at 100. Confidence is a rule-assigned statement about the pattern, never a probability of compromise.

Exact parameters, bounds, evidence capture and false-positive notes are in
[docs/detection-rules.md](docs/detection-rules.md).

## Architecture

```mermaid
flowchart LR
    subgraph Sources
      F[JSONL / CSV imports]
      R[Seeded synthetic replay]
    end
    F --> P
    R --> P
    subgraph API["FastAPI service (sentinel_api)"]
      P[Parse + validate] --> N[Normalise, redact, fingerprint]
      N --> Q[(Bounded batch queue)]
      Q --> W[Pipeline worker]
      W --> D[Rules + scoring<br/>sentinel_detector]
      D --> C[Correlation + incidents]
    end
    W --> DB[(PostgreSQL 16<br/>least-privilege role)]
    C --> DB
    DB --> O[stream_event outbox] --> SSE[SSE /api/v1/stream]
    SSE --> UI[React dashboard]
    UI -->|REST + CSRF| API
```

- `services/detector` is pure, I/O-free logic: normalisation, rules, scoring, lifecycle and the
  synthetic generator.
- `services/api` handles HTTP, persistence, the pipeline worker, the replay engine, SSE and reports.
- `apps/dashboard` is React 19 + TypeScript + Vite + Recharts.

Further reading:
- [Architecture](docs/architecture.md): components, sequence and data model
- [API reference](docs/api.md), plus the generated [`openapi.json`](docs/openapi.json)
- [ADRs](docs/adr/)
- [Software bill of materials](docs/sbom.cdx.json) (CycloneDX, from `scripts/generate_sbom.py`)

**Stack:** Python 3.12+, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, React 19, TypeScript,
Vite, Recharts, Server-Sent Events, pytest, Vitest, Playwright with axe-core, Docker Compose and
GitHub Actions.

## Testing

| Suite | Command | Result on 2026-12-01 |
|---|---|---|
| Backend unit + integration | `.venv\Scripts\python -m pytest -q` | 320 passed |
| Static checks | `ruff check`, `ruff format --check`, `mypy` (strict) | clean |
| Dashboard unit | `cd apps/dashboard; npm test` | 27 passed |
| Dashboard lint, types, build | `npm run lint; npm run typecheck; npm run build` | clean |
| End-to-end (Playwright + axe) | `npm run e2e` | 33 passed |

Integration tests and the E2E server use the disposable `sentinel_test` database. The E2E suite runs
the full analyst workflow:
1. Start the application.
2. Replay synthetic telemetry.
3. Validate an import with rejected rows.
4. Confirm the rules fired.
5. Confirm the incidents were correlated.
6. Check the dashboard.
7. Investigate the incident.
8. Review the evidence.
9. Go through the guarded status changes.
10. Download a masked report.
11. Check the audit records.

It also covers:
- idempotent replay and browser security behaviour;
- rule editing with dry run;
- live updates over the event stream;
- the typed purge confirmation;
- WCAG 2.2 AA axe checks on every page in both themes;
- keyboard navigation and a 390px mobile layout.

 [CI](.github/workflows/ci.yml) runs the same
suites. The first GitHub Actions run (2026-12-01, commit `3f4ece5`) passed all four jobs: backend, dashboard, end-to-end and container image.

Before release, the stack was also checked by hand from a fresh clone. `scripts/bootstrap.py` and a
single `docker compose up -d --build` produced a healthy stack. The same workflow then passed over
the HTTP API, and the data survived an app restart. Replaying the same seed again added 0 events
(393 duplicates). Pipeline throughput figures are in [docs/benchmarking.md](docs/benchmarking.md).

## Security

The full analysis is in the [threat model](docs/threat-model.md) and the
[security coverage matrix](docs/security-coverage-matrix.md). The matrix covers the 20 assessed
attack classes plus SQL injection, XSS, broken access control, malicious uploads, resource
exhaustion and the supply chain. Highlights:

- **Binding and access:** binds to loopback only. It refuses to start off-loopback without an owner
  token. The token is exchanged for a server-side session cookie (HttpOnly, SameSite=Strict).
  CSRF uses a double-submit token plus a strict same-origin check.
- **Database:** a least-privilege runtime role runs separately from the migration owner, which runs
  in a one-shot container. The audit log is append-only, enforced by triggers. All queries are
  parameterised.
- **Hostile input:**
  - Strict JSON parsing rejects duplicate keys and NaN.
  - Size, depth and row limits apply.
  - Content sniffing rejects binary files disguised as text.
  - Upload filenames are sanitised.
  - Secrets are redacted.
  - Untrusted strings are rendered as text only; ESLint bans `dangerouslySetInnerHTML`.
  - Markdown reports escape and defang content.
- **HTTP:**
  - A strict CSP and anti-framing headers are set.
  - Request bodies are size-limited.
  - Login and mutations are rate-limited.
  - `X-Forwarded-*` headers are ignored.
  - Error envelopes carry correlation IDs and never echo input.

Report a vulnerability as described in [SECURITY.md](SECURITY.md).

## Limitations

SENTINEL is a single-owner lab for synthetic and explicitly authorised telemetry.
- It is not hardened for internet exposure or multi-user deployment.
- It has no SIEM connectors or agents.
- The rules are deliberately simple and transparent heuristics.

Known limitations are listed in [docs/known-limitations.md](docs/known-limitations.md).

## Roadmap

- Hash-pinned Python requirements and a dependency audit step.
- Read-only analyst accounts with role-based access.
- More rule types (sequence and threshold-over-baseline) with golden replay fixtures.
- An optional collector for authorised local log files.

## Project documents

[Design specification (PDF)](docs/design-spec.pdf) ·
[Specification summary](docs/specification-summary.md) ·
[Requirements tracker](REQUIREMENTS_TRACKER.md) ·
[Development status](DEVELOPMENT_STATUS.md) ·
[Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md)

## Licence

[MIT](LICENSE) © 2026 Christopher Doyle

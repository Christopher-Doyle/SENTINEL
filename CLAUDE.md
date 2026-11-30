# CLAUDE.md — SENTINEL working notes for AI coding sessions

SENTINEL is a defensive, local-first security-event detection and incident-triage lab
(public portfolio project). Source of truth for requirements: the design specification
(`docs/specification-summary.md` summarises it; requirement IDs ST-F01..F09, ST-N01..N03).
**Read `DEVELOPMENT_STATUS.md` first** — it says exactly where work stopped.

## Hard rules
- Defensive only. No scanning, exploitation, credential testing, outbound telemetry or real-host access.
- Synthetic data uses fabricated identities and RFC 5737 IPs only. Never commit real logs or secrets.
- Never present synthetic findings as real attacks; never fabricate test results or metrics.
- Ask the owner before: installing new dependencies, pushing to GitHub, publishing releases,
  destructive filesystem changes, exposing the app beyond localhost.
- Do not touch other projects (ATLAS, NEXUS, VANTAGE, PULSE).

## Layout
```
services/detector/sentinel_detector/  pure logic: normalise, rules, scoring, lifecycle, synthetic (no I/O)
services/api/sentinel_api/            FastAPI app: config, models, security, routers/, services/
services/api/migrations/              Alembic (schema owner role); app never creates tables
apps/dashboard/                       React 19 + TS + Vite analyst UI (Recharts, lucide-react)
packages/event-schema/                JSON Schema for the canonical event envelope
fixtures/                             synthetic replay snapshots + import samples (regenerate: scripts/generate_fixtures.py)
tests/unit, tests/integration         pytest (integration needs TEST_DATABASE_URL)
tests/golden/                         golden replay expectations
docs/                                 architecture, API, rules, threat model, security matrix, ADRs
```

## Commands (PowerShell, repo root)
```powershell
python scripts/bootstrap.py            # .venv + dev requirements + sentinel-dev.pth + npm ci + .env (if missing)
python scripts/setup_env.py            # creates .env with random secrets (once; bootstrap calls it)
docker compose up -d --build           # full stack: db -> one-shot migrate -> app on 127.0.0.1:8740
docker compose up -d db                # Postgres 16 on 127.0.0.1:5433 (+ sentinel_test DB, sentinel_app role)
.venv\Scripts\python -m sentinel_api.cli migrate
.venv\Scripts\python -m sentinel_api.main          # API + built dashboard on http://127.0.0.1:8740
.venv\Scripts\python -m pytest -q                  # backend tests (unit + integration)
.venv\Scripts\ruff check services tests scripts; .venv\Scripts\mypy
cd apps/dashboard; npm run lint; npm run typecheck; npm test; npm run build; npm run e2e
cd apps/dashboard; npm run screenshots              # regenerates docs/screenshots/*.png from a real run
.venv\Scripts\python -m sentinel_api.cli export-openapi docs/openapi.json   # CI fails if stale
.venv\Scripts\python scripts/benchmark_pipeline.py --seeds 25              # wipes sentinel_test only
```
E2E uses `scripts/e2e_server.py` on port 8741 against `sentinel_test` (a fixed test token; the
`setup` project signs in once and stores `e2e/.auth/owner.json`, which is gitignored).
Never read or print `.env`.
The venv has a `sentinel-dev.pth` so `services/api` and `services/detector` are importable
(created by `scripts/bootstrap.py`).

## Conventions
- Python 3.12+, strict mypy, ruff (line 120). Pure logic stays in `sentinel_detector`.
- DB: sync SQLAlchemy 2.0 in threads; one transaction per pipeline batch; outbox `stream_event` rows for SSE.
- Errors: `DomainError(status, message, fields=...)` -> `{"error": {...}}`; never echo hostile input.
- Every mutation: CSRF dependency (`MutationDep`), version precondition where stateful, audit row.
- Frontend: render untrusted strings as text only (no `dangerouslySetInnerHTML`), every chart has a table alternative.

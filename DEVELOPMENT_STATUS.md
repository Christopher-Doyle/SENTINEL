# Development status

_Last updated: 2026-11-30 (session 1)_

## Current milestone
M2 — Analyst dashboard (frontend). M1 backend is complete and verified.

## Completed and verified
- M0 Workspace: repo cloned to `C:\Users\doyle\source\repos\SENTINEL`, deps approved & installed
  (.venv Python 3.14, npm in apps/dashboard), Postgres 16 container with least-privilege role.
- M1 Backend: detector package, normalisation/redaction/dedupe, 5 rules (ST-R001..R005),
  scoring, correlation, incident lifecycle, imports (upload + local), replay engine, SSE,
  reports, rules tuning/dry-run, purge, retention, auth/CSRF/rate limits, audit triggers.
  Verified: 177 pytest tests pass, ruff clean, mypy --strict clean.

## Next steps
1. Build `apps/dashboard` (routes: overview, events, incidents, incident detail, detections/rules,
   data sources, reports, system). Vitest + Playwright + axe.
2. Dockerfile, CI workflow, docs (architecture, API export, threat model, security matrix, ADRs).
3. Screenshots, README, release prep (v0.1.0 tag locally — do not push without approval).

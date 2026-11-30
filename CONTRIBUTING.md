# Contributing

Thanks for your interest. SENTINEL is a personal portfolio project, but issues and focused pull
requests are welcome.

## Ground rules

- **Defensive only.** Do not add scanning, exploitation, credential testing, outbound telemetry
  or access to real hosts.
- **Synthetic data only.** Fixtures use fabricated identities and RFC 5737 documentation IP
  addresses. Never commit real logs, personal data or secrets.
- **Keep findings explainable.** A new rule must show its thresholds, its score components and its
  evidence, the way the existing rules do.
- **Don't add attack surface for show.** Add an authentication protocol, query language or parser
  only if a feature needs it.

## Setup

```powershell
python scripts/bootstrap.py
docker compose up -d db
.venv\Scripts\python -m sentinel_api.cli migrate
```

See the [README](README.md#quick-start) and [docs/configuration.md](docs/configuration.md).

## Checks to run before a pull request

```powershell
.venv\Scripts\ruff check services tests scripts
.venv\Scripts\ruff format --check services tests scripts
.venv\Scripts\mypy
.venv\Scripts\python -m pytest -q
cd apps/dashboard; npm run lint; npm run typecheck; npm test; npm run build; npm run e2e
```

CI runs the same steps. It also fails if `docs/openapi.json` is stale; regenerate it with
`python -m sentinel_api.cli export-openapi docs/openapi.json`.

## Conventions

- Commits use [Conventional Commits](https://www.conventionalcommits.org/), such as `fix(reports): ...`,
  with one logical change per commit.
- Python 3.12+, `mypy --strict` and Ruff with a line length of 120. Pure logic belongs in
  `services/detector`.
- Every mutating endpoint uses the CSRF dependency and writes an audit row.
- Frontend code renders untrusted strings as text only, and every chart has a table alternative.
- Don't weaken a test to make it pass. Fix the code, or explain why the expectation was wrong.

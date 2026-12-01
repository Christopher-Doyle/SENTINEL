# Development status

_Last updated: 2026-12-01 (v0.1.0 pushed; Dependabot PRs handled; CI green)_

## Where things stand

v0.1.0 is on GitHub: `main` (87 commits) and the `v0.1.0` tag were pushed on 2026-12-01, and
the first GitHub Actions run passed all four jobs. No GitHub release has been published yet: the
owner approved it, but publishing needs a signed-in GitHub session, which the AI session did not have.

The first 10 Dependabot PRs were handled the same day, and CI passed on every job afterwards
(commit `11b2f3b`):
- Merged after their CI passed: #1, #3, #5 and #6 (Actions v7), #4 (python:3.15-slim image),
  #9 (`@types/node` 26).
- Merged with a fix: #7 (SQLAlchemy 2.1; one annotation removed for mypy) and #8 (jest-dom 8;
  its end-to-end failure was a race in the workflow test, now fixed).
- Declined: #2 (Node 25, end of life on 2026-06-01). The image and CI moved to Node 26 LTS instead,
  and Dependabot closed #2 itself. #10 (TypeScript 7) cannot install because typescript-eslint
  accepts typescript <6.1.0. Dependabot now ignores TypeScript 7 and should close #10 on its next run.
- CI now runs the backend job on Python 3.12 and 3.15.

Requirements: **107 of 130 Complete (82.3%)**. See [REQUIREMENTS_TRACKER.md](REQUIREMENTS_TRACKER.md).

## Verified on 2026-12-01

| Check | Result |
|---|---|
| Backend: `pytest` (unit and integration) | 276 passed, in both the working copy and a fresh clone |
| Ruff, `ruff format --check`, `mypy --strict` | clean |
| Dashboard: ESLint, `tsc`, Vitest, production build | clean; 27 tests passed |
| End-to-end: Playwright with axe (11-step workflow, security, accessibility) | 20 passed, in both the working copy and a fresh clone |
| `npm audit --omit=dev --audit-level=high` | 0 vulnerabilities |
| `docs/openapi.json` | matches the generated schema |
| Clean install: `scripts/bootstrap.py`, then `docker compose up -d --build` | healthy stack; one-shot migration exited 0 |
| Workflow over HTTP on the clean stack, then an app restart | passed; data persisted; a repeat replay added 0 events |
| Secret scan of the working tree and full history | no credentials; commit authors use the GitHub noreply address |
| GitHub Actions, first run (commit `3f4ece5`) | passed: backend, dashboard, end-to-end and container image |
| GitHub Actions after the Dependabot merges (commit `11b2f3b`) | passed: backend on Python 3.12 and 3.15, dashboard, end-to-end and container image |
| Local checks after the Dependabot merges | dashboard lint, typecheck, 27 Vitest tests and build passed; backend unit tests passed on SQLAlchemy 2.1. Integration tests ran only in CI because Docker Desktop failed to start locally. |
| Pipeline benchmark | about 830–880 events/s once warm; see `docs/benchmarking.md` |

Release preparation found and fixed four bugs, each with a regression test or a recorded check:
- Detection order depended on random event IDs when timestamps tied.
- Markdown reports could autolink e-mail addresses.
- The Docker build context included the test tooling, which broke the image build from a clean
  clone.
- Tests read the developer's `.env`.

## Working conventions

- **Commits:** commit each small, coherent unit of work, so the history has at least 80 commits in
  total (owner requirement; 87 at v0.1.0). Each commit builds and passes its relevant tests, and uses
  a Conventional Commits message. Don't pad with trivial commits.
- **Branch:** commits go to local `main`. Pushing to GitHub needs the owner's approval.

## Waiting on the owner

1. **Pushing.** The owner approved pushes for this work; commits use the GitHub
   `users.noreply.github.com` address, which is set in this repo's git config.
2. **PR #10** (TypeScript 7), if Dependabot does not close it after the new ignore rule.
3. **`.env.example`.** It was blocked by a local permission rule on `.env*` files.
   `docs/configuration.md` documents every variable in the meantime.
4. **Publishing the GitHub release for `v0.1.0`** (approved; needs a signed-in browser session).
5. **Whether to add the design specification PDF** to `docs/`.

## Next steps after release

- An SBOM: `pip-licenses` or CycloneDX, which would need approval for a new dependency.
- Hash-pinned Python requirements, and a Python vulnerability audit in CI.
- Automated tests for a database restart during processing, and for the untested controls listed
  in the security matrix's Gaps section.
- An accessibility audit of the light theme.
- Code-splitting the charting bundle (757 KB minified).

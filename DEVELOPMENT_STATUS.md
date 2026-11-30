# Development status

_Last updated: 2026-12-01 (release preparation for v0.1.0)_

## Where things stand

v0.1.0 is prepared **locally**: every milestone is implemented, verified on a clean clone and tagged
`v0.1.0`. **Nothing has been pushed to GitHub.** Pushing and publishing the release both wait for
the owner's approval.

Requirements: **106 of 130 Complete (81.5%)**. See [REQUIREMENTS_TRACKER.md](REQUIREMENTS_TRACKER.md).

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
| Secret scan of the working tree and full history | no credentials (see the e-mail note below) |
| Pipeline benchmark | about 830–880 events/s once warm; see `docs/benchmarking.md` |

Release preparation found and fixed four bugs, each with a regression test or a recorded check:
- Detection order depended on random event IDs when timestamps tied.
- Markdown reports could autolink e-mail addresses.
- The Docker build context included the test tooling, which broke the image build from a clean
  clone.
- Tests read the developer's `.env`.

## Working conventions

- **Commits:** commit each small, coherent unit of work, so the history has at least 80 commits in
  total (owner requirement; 86 at v0.1.0). Each commit builds and passes its relevant tests, and uses
  a Conventional Commits message. Don't pad with trivial commits.
- **Branch:** commits go to local `main`. Pushing to GitHub needs the owner's approval.

## Waiting on the owner

1. **Push to `origin main`.** Pushing from this session was blocked by the local permission
   classifier, and nothing was worked around. CI has therefore never run on GitHub.
2. **Commit author e-mail.** The local commits use a personal e-mail address as the author, whereas
   the existing GitHub commit uses the `users.noreply.github.com` address. Rewrite the authors
   before pushing if that address should stay private. Rewriting changes every commit hash, so the
   `v0.1.0` tag would need re-creating.
3. **`.env.example`.** It was blocked by a local permission rule on `.env*` files.
   `docs/configuration.md` documents every variable in the meantime.
4. **Publishing the GitHub release for `v0.1.0`.**
5. **Whether to add the design specification PDF** to `docs/`.

## Next steps after release

- An SBOM: `pip-licenses` or CycloneDX, which would need approval for a new dependency.
- Hash-pinned Python requirements, and a Python vulnerability audit in CI.
- Automated tests for a database restart during processing, and for the untested controls listed
  in the security matrix's Gaps section.
- An accessibility audit of the light theme.
- Code-splitting the charting bundle (757 KB minified).

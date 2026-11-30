# Security policy

SENTINEL is a defensive, local-first lab for synthetic and explicitly authorised telemetry. It is
designed to run on a single machine and bind to `127.0.0.1`. It is not a hardened, internet-facing
or multi-tenant service. Read the [threat model](docs/threat-model.md) for the assumptions behind
its controls.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes: fixes land on `main` |

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
**[private vulnerability reporting](https://github.com/Christopher-Doyle/SENTINEL/security/advisories/new)**
(*Security → Report a vulnerability*). Don't open a public issue for an unfixed vulnerability.

A useful report includes:
- the affected version or commit
- steps to reproduce against a local instance
- the impact you observed

This is a personal portfolio project, so responses are best-effort. You can expect an
acknowledgement within 7 days. Confirmed issues are fixed on `main` and credited in the changelog
unless you prefer otherwise.

## Testing rules

Test only against an instance **you run yourself** with synthetic data:
- Don't scan, probe or attack systems you do not own.
- Don't submit real personal or production security logs in reports or issues.
- The bundled fixtures use fabricated identities and RFC 5737 documentation addresses for this reason.

## What is in place

The [security coverage matrix](docs/security-coverage-matrix.md) maps 26 attack classes to the
controls, regression tests and remaining limitations. In summary:

- **Access:**
  - Loopback binding by default.
  - Startup refuses non-loopback binding without an owner token.
  - Server-side sessions with HttpOnly, SameSite=Strict cookies.
  - CSRF double-submit token plus a strict same-origin check.
  - Rate-limited sign-in and mutations.
- **Data layer:**
  - A least-privilege runtime database role.
  - Migrations run in a separate one-shot container.
  - Parameterised queries only.
  - An append-only audit log enforced by triggers.
- **Untrusted telemetry:**
  - Strict JSON (no duplicate keys or NaN).
  - Size, depth and row limits.
  - Binary-content rejection.
  - Filename sanitisation.
  - Secret redaction.
  - Text-only rendering in the UI.
  - Escaped and defanged Markdown reports, with keyed pseudonyms for masked identifiers.
- **HTTP:**
  - Strict Content Security Policy and anti-framing headers.
  - Body-size limits.
  - `X-Forwarded-*` ignored.
  - Error responses that never echo input.

Known gaps and trade-offs are listed in [docs/known-limitations.md](docs/known-limitations.md).

## Secrets

`.env` is generated locally by `scripts/setup_env.py` and is gitignored. The repository contains no
credentials. The only fixed credentials are in the CI workflow, and they protect a disposable CI
database that exists only for the length of a job.

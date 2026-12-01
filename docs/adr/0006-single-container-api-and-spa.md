# ADR 0006: One container serves the API and the built dashboard

Status: accepted (as implemented in `Dockerfile`, `docker-compose.yml`,
`services/api/sentinel_api/main.py`)

## Context

The dashboard is a static React build. Session and CSRF cookies are `SameSite=Strict`, the CSP
is `default-src 'self'`, and the API rejects unexpected `Origin` values. The target is a
one-command local start.

## Decision

* A multi-stage `Dockerfile` builds the dashboard with Node (26 LTS since December 2026, 22 at
  first) and copies `dist/` into a Python slim runtime image (3.15 since December 2026, 3.12 at first).
* FastAPI mounts `/assets` from the build and returns `index.html` for other non-API `GET`
  paths (only top-level files inside the build directory are served directly). Unknown
  `/api/*` paths return a JSON 404.
* Under Compose, a one-shot `migrate` container applies migrations and exits; the app container
  then starts. Both run as non-root uid 10001 with a read-only root
  filesystem, `tmpfs /tmp`, all capabilities dropped and `no-new-privileges`; only `/data` is
  writable. Ports are published on `127.0.0.1`.
* For development, Vite serves the SPA on `127.0.0.1:5173` and proxies `/api` and `/health` to
  the API.

## Consequences

* The SPA and API share one origin: no CORS configuration, cookies and CSP stay strict.
* One image to build and run; the dashboard version always matches the API version.
* Frontend changes require rebuilding the image; static files are served by Python rather
  than a dedicated web server, which is adequate for a single user.
* The same image serves both roles. Under Compose only the one-shot `migrate` container receives
  the owner database credentials (see ADR 0007). A standalone `docker run` with
  `MIGRATION_DATABASE_URL` set would migrate in the serving container and keep them.

## Alternatives considered

* **Separate nginx container for the SPA with a reverse proxy**: more configuration, and the
  API would then need to trust proxy headers, which it deliberately does not.
* **Separate origins with CORS**: weakens `SameSite=Strict` cookies and the Origin check.

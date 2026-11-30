# ADR 0003: Owner access token, server-side sessions and double-submit CSRF

Status: accepted (as implemented in `services/api/sentinel_api/security.py`,
`routers/session.py`, `apps/dashboard/src/api/client.ts`)

## Context

SENTINEL is a single-owner tool bound to loopback by default. It handles imported telemetry
that may be sensitive, and its UI is a browser SPA served from the same origin as the API. It
needs authentication without a user database, revocation on sign-out, and protection of
state-changing requests from cross-site requests.

## Decision

* **Owner access token**: `SENTINEL_ACCESS_TOKEN` (>= 24 chars), or a random token generated at
  start-up and printed once when bound to loopback. Start-up fails on a non-loopback bind without
  a configured token. Only the SHA-256 is held in memory; comparisons are constant-time.
* **Server-side sessions**: sign-in exchanges the access token for a random session token
  stored as a SHA-256 hash in `analyst_session` with an expiry (`SESSION_TTL_MINUTES`) and a
  `revoked` flag. The token travels in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` when
  `COOKIE_SECURE`).
* **CSRF**: a second random token is set in a JS-readable `SameSite=Strict` cookie and its hash
  stored with the session. Every mutation (`MutationDep`) must send `X-CSRF-Token` equal to the
  cookie and matching the stored hash. When `Origin` is present it must equal the request's own
  origin (same scheme and `host:port` as the `Host` header) or an exact `ALLOWED_ORIGINS` entry.
* Sign-in is rate-limited (5/min per peer) and failed attempts are audited.

## Consequences

* Sign-out and expiry take effect immediately on the server; the SSE stream re-checks the session
  every 60 s.
* Every authenticated request costs one indexed lookup in `analyst_session`.
* There is one identity (`owner`); audit records cannot distinguish people sharing the token.
* Rate limiting is per process and resets on restart.
* Not designed for multiple users, roles, or exposure beyond localhost.

## Alternatives considered

* **JWT bearer tokens**: no server state, but revocation needs a deny-list anyway, tokens in
  `localStorage` are reachable by injected script, and cookie-carried JWTs still need CSRF
  protection.
* **HTTP Basic auth**: credentials sent on every request, no sign-out, poor UX.
* **Full user accounts / OIDC**: out of scope for a single-owner local lab.
* **SameSite=Strict cookies alone**: a reasonable baseline, but the explicit token check also
  covers same-site attackers (other localhost ports) and older browsers.

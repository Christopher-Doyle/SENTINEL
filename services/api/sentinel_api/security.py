"""Authentication, CSRF, rate limiting and HTTP hardening.

Model: a single owner signs in with an access token (from configuration, or a
random token generated at start-up and printed to the console when bound to
loopback). A server-side session (hashed token in the database) is carried
in an HttpOnly, SameSite=Strict cookie. Every state-changing request must
also present a CSRF token header (double-submit, verified against a hash
stored with the session) and pass an Origin check.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinel_api.config import Settings, get_settings
from sentinel_api.db import get_db
from sentinel_api.models import AnalystSession

logger = logging.getLogger("sentinel.security")

SESSION_COOKIE = "sentinel_session"
CSRF_COOKIE = "sentinel_csrf"
CSRF_HEADER = "x-csrf-token"
OWNER = "owner"
MIN_TOKEN_LENGTH = 24


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class AccessToken:
    """Holds the configured or generated owner access token (never logged)."""

    def __init__(self, settings: Settings) -> None:
        configured = settings.sentinel_access_token.get_secret_value() if settings.sentinel_access_token else ""
        self.generated = False
        if configured:
            if len(configured) < MIN_TOKEN_LENGTH:
                raise RuntimeError(f"SENTINEL_ACCESS_TOKEN must be at least {MIN_TOKEN_LENGTH} characters")
            self._hash = sha256(configured)
            self._plain: str | None = None
        else:
            if not settings.is_loopback:
                raise RuntimeError(
                    "Refusing to bind to a non-loopback address without SENTINEL_ACCESS_TOKEN configured."
                )
            token = secrets.token_urlsafe(32)
            self._hash = sha256(token)
            self._plain = token
            self.generated = True

    def reveal_generated(self) -> str | None:
        """Return the generated token once (for the start-up banner)."""
        token, self._plain = self._plain, None
        return token

    @property
    def mask_salt(self) -> str:
        """Per-install secret salt for report pseudonyms, derived from (never equal to) the token.

        A public constant salt would let anyone recover masked names by hashing guesses.
        """
        return hmac.new(self._hash.encode(), b"sentinel-report-masking-v1", "sha256").hexdigest()

    def verify(self, candidate: str) -> bool:
        if not candidate or len(candidate) > 512:
            return False
        return hmac.compare_digest(sha256(candidate), self._hash)


_access_token: AccessToken | None = None


def init_access_token(settings: Settings) -> AccessToken:
    global _access_token
    _access_token = AccessToken(settings)
    return _access_token


def get_access_token() -> AccessToken:
    if _access_token is None:
        return init_access_token(get_settings())
    return _access_token


# --- sessions --------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class NewSession:
    session_token: str
    csrf_token: str
    expires_at: datetime


def create_session(db: Session, settings: Settings) -> NewSession:
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(minutes=settings.session_ttl_minutes)
    db.add(AnalystSession(token_hash=sha256(session_token), csrf_hash=sha256(csrf_token), expires_at=expires))
    db.commit()
    return NewSession(session_token, csrf_token, expires)


def lookup_session(db: Session, token: str | None) -> AnalystSession | None:
    if not token or len(token) > 256:
        return None
    row = db.scalar(select(AnalystSession).where(AnalystSession.token_hash == sha256(token)))
    if row is None or row.revoked or row.expires_at <= datetime.now(UTC):
        return None
    return row


def require_session(request: Request, db: Annotated[Session, Depends(get_db)]) -> AnalystSession:
    session = lookup_session(db, request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise HTTPException(status_code=401, detail="Sign in required.")
    return session


def _origin_allowed(request: Request, settings: Settings) -> bool:
    origin = request.headers.get("origin")
    if origin is None:
        return True  # same-origin fetches from older browsers may omit it; CSRF token still required
    if origin in settings.allowed_origins:
        return True
    # Same origin means same scheme, host *and port* as this request. Comparing hostnames
    # alone would trust any other local service (http://localhost:<other port>), which can
    # also read the non-HttpOnly CSRF cookie because cookies are not port-scoped.
    # The Host header has already been checked against ALLOWED_HOSTS by TrustedHostMiddleware.
    parts = urlsplit(origin)
    host_header = request.headers.get("host", "").lower()
    return bool(host_header) and parts.scheme == request.url.scheme and parts.netloc.lower() == host_header


def require_csrf(request: Request, session: Annotated[AnalystSession, Depends(require_session)]) -> AnalystSession:
    settings = get_settings()
    if not _origin_allowed(request, settings):
        raise HTTPException(status_code=403, detail="Cross-origin request rejected.")
    header = request.headers.get(CSRF_HEADER, "")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if not header or len(header) > 256 or not hmac.compare_digest(header, cookie):
        raise HTTPException(status_code=403, detail="Missing or invalid CSRF token.")
    if not hmac.compare_digest(sha256(header), session.csrf_hash):
        raise HTTPException(status_code=403, detail="Missing or invalid CSRF token.")
    return session


SessionDep = Annotated[AnalystSession, Depends(require_session)]
MutationDep = Annotated[AnalystSession, Depends(require_csrf)]


# --- rate limiting ---------------------------------------------------------
class RateLimiter:
    """Sliding-window limiter keyed by the TCP peer address.

    ``X-Forwarded-For`` and similar headers are deliberately ignored: SENTINEL
    is not deployed behind a trusted proxy, so those headers are attacker
    controlled (see security coverage matrix: spoofed IP headers).
    """

    def __init__(self, limit: int, period_seconds: float, max_keys: int = 10_000) -> None:
        self.limit = limit
        self.period = period_seconds
        self.max_keys = max_keys
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, key: str) -> float | None:
        """Record a hit; return seconds to wait if the limit is exceeded."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits.pop(key, None) or deque()
            while hits and now - hits[0] > self.period:
                hits.popleft()
            self._hits[key] = hits
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
            if len(hits) >= self.limit:
                return max(0.1, self.period - (now - hits[0]))
            hits.append(now)
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(limiter: RateLimiter, request: Request) -> None:
    wait = limiter.check(client_key(request))
    if wait is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please wait and retry.",
            headers={"Retry-After": str(int(wait) + 1)},
        )


login_limiter = RateLimiter(limit=5, period_seconds=60)
mutation_limiter = RateLimiter(limit=240, period_seconds=60)
import_limiter = RateLimiter(limit=10, period_seconds=60)


# --- ASGI middleware -------------------------------------------------------
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, hsts: bool = False) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                extra = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
                    (b"content-security-policy", CSP.encode()),
                ]
                if path.startswith("/api/") or path.startswith("/health"):
                    extra.append((b"cache-control", b"no-store"))
                if self.hsts:
                    extra.append((b"strict-transport-security", b"max-age=31536000"))
                existing = {k.lower() for k, _ in headers}
                headers.extend((k, v) for k, v in extra if k not in existing)
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Rejects oversized request bodies with 413, including chunked uploads."""

    def __init__(self, app: ASGIApp, default_limit: int, upload_limit: int, upload_paths: tuple[str, ...]) -> None:
        self.app = app
        self.default_limit = default_limit
        self.upload_limit = upload_limit
        self.upload_paths = upload_paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")
        limit = self.upload_limit if path in self.upload_paths else self.default_limit
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _plain_error(send, 400, "Invalid Content-Length header.")
                    return
                if declared > limit:
                    await _plain_error(send, 413, f"Request body exceeds {limit} bytes.")
                    return
        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLarge(limit)
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge as exc:
            if not response_started:
                await _plain_error(send, 413, f"Request body exceeds {exc.limit} bytes.")


class BodyTooLarge(Exception):
    def __init__(self, limit: int) -> None:
        super().__init__(limit)
        self.limit = limit


async def _plain_error(send: Send, status: int, detail: str) -> None:
    import json

    body = json.dumps({"error": {"status": status, "message": detail}}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})

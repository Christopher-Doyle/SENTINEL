"""SENTINEL FastAPI application factory."""

from __future__ import annotations

import logging
import re
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinel_api.config import VERSION, Settings, get_settings
from sentinel_api.db import session_scope
from sentinel_api.errors import error_body, install_error_handlers
from sentinel_api.observability import configure_logging, correlation_id_var, log_fields, new_correlation_id
from sentinel_api.routers import analysis, ingest, session, system
from sentinel_api.security import BodySizeLimitMiddleware, SecurityHeadersMiddleware, init_access_token
from sentinel_api.services.runtime import Runtime
from sentinel_api.services.workflow import ensure_rules

logger = logging.getLogger("sentinel.app")
_SAFE_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
DEFAULT_STATIC = Path(__file__).resolve().parents[3] / "apps" / "dashboard" / "dist"


class CorrelationMiddleware:
    """Assigns a correlation ID to every request and logs one structured line per request."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.log = logging.getLogger("sentinel.http")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = dict(scope.get("headers", [])).get(b"x-request-id", b"").decode("latin-1")
        cid = incoming if _SAFE_ID.match(incoming) else new_correlation_id()
        token = correlation_id_var.set(cid)
        start = time.perf_counter()
        status = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message.setdefault("headers", []).append((b"x-correlation-id", cid.encode()))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            path = scope.get("path", "")
            if not path.startswith("/assets/"):
                log_fields(
                    self.log,
                    logging.INFO,
                    "request",
                    method=scope.get("method"),
                    path=path[:200],
                    status=status,
                    duration_ms=round((time.perf_counter() - start) * 1000, 1),
                )
            correlation_id_var.reset(token)


def _banner(token: str, settings: Settings) -> None:
    sys.stderr.write(
        "\n" + "=" * 72 + "\n"
        "  SENTINEL generated a one-time access token for this run:\n\n"
        f"    {token}\n\n"
        f"  Open http://{settings.app_host}:{settings.app_port} and paste it to sign in.\n"
        "  Set SENTINEL_ACCESS_TOKEN in .env to use a stable token instead.\n" + "=" * 72 + "\n\n"
    )


def create_app(settings: Settings | None = None, static_dir: Path | None = None, start_runtime: bool = True) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    access = init_access_token(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.uploads_dir.mkdir(parents=True, exist_ok=True)
        if settings.local_imports_dir is None:
            settings.imports_dir.mkdir(parents=True, exist_ok=True)
        with session_scope() as db:
            ensure_rules(db)
        generated = access.reveal_generated()
        app.state.token_generated = generated is not None
        if generated:
            _banner(generated, settings)
        runtime: Runtime = app.state.runtime
        if start_runtime:
            await runtime.start()
        log_fields(
            logger,
            logging.INFO,
            "sentinel started",
            version=VERSION,
            env=settings.app_env,
            host=settings.app_host,
            port=settings.app_port,
        )
        try:
            yield
        finally:
            await runtime.stop()

    app = FastAPI(
        title="SENTINEL API",
        version=VERSION,
        description=(
            "Explainable, local-first security event detection and incident triage. "
            "Defensive lab software: synthetic data by default; findings are heuristics, not attributions."
        ),
        lifespan=lifespan,
        docs_url=None,  # Swagger UI loads assets from a CDN; the schema is served at /api/openapi.json
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.runtime = Runtime(settings)
    app.state.token_generated = False
    install_error_handlers(app)

    app.include_router(system.router)
    app.include_router(session.router)
    app.include_router(ingest.router)
    app.include_router(analysis.router)

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    async def api_not_found(path: str) -> JSONResponse:
        return JSONResponse(error_body(404, "Endpoint not found."), status_code=404)

    static = static_dir if static_dir is not None else DEFAULT_STATIC
    if (static / "index.html").is_file():
        index = static / "index.html"
        if (static / "assets").is_dir():
            app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")
        static_root = static.resolve()

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str) -> FileResponse:
            # Serve real top-level files (favicon etc.) from the build directory only;
            # everything else falls back to the SPA shell for client-side routing.
            candidate = (static_root / path).resolve() if path else index
            if path and candidate.is_file() and candidate.parent == static_root:
                return FileResponse(candidate)
            return FileResponse(index, headers={"Cache-Control": "no-cache"})

    # Middleware order: the last added runs first.
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.cookie_secure)
    app.add_middleware(
        BodySizeLimitMiddleware,
        default_limit=64 * 1024,
        upload_limit=settings.max_upload_bytes + 64 * 1024,
        upload_paths=("/api/v1/sources/import",),
    )
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[h.strip("[]") for h in settings.allowed_hosts]
        + [h for h in settings.allowed_hosts if h.startswith("[")],
    )
    app.add_middleware(CorrelationMiddleware)
    return app


def run() -> None:
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "sentinel_api.main:create_app",
        factory=True,
        host=settings.app_host,
        port=settings.app_port,
        log_config=None,
        access_log=False,
        proxy_headers=False,  # never trust X-Forwarded-* (no trusted proxy in front of SENTINEL)
        server_header=False,
        timeout_keep_alive=5,
        limit_concurrency=200,
        h11_max_incomplete_event_size=16 * 1024,
    )


if __name__ == "__main__":
    run()

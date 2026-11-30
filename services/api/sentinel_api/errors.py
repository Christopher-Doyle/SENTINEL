"""Canonical error responses (spec section 07, "Canonical errors").

Every error body has the same shape::

    {"error": {"status": 409, "message": "...", "correlation_id": "...", "fields": [...]}}

Unexpected errors return an opaque message plus the correlation ID; details
are only written to the server log.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from sentinel_api.observability import current_correlation_id

logger = logging.getLogger("sentinel.errors")


class DomainError(Exception):
    def __init__(
        self,
        status: int,
        message: str,
        *,
        fields: list[dict[str, str]] | None = None,
        headers: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.fields = fields or []
        self.headers = headers
        self.extra = extra or {}


def not_found(what: str = "Resource") -> DomainError:
    return DomainError(404, f"{what} not found.")


def error_body(status: int, message: str, fields: list[dict[str, str]] | None = None, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"status": status, "message": message, "correlation_id": current_correlation_id()}
    if fields:
        body["fields"] = fields
    body.update(extra)
    return {"error": body}


def _field_errors(exc: RequestValidationError) -> list[dict[str, str]]:
    out = []
    for err in exc.errors()[:50]:
        loc = ".".join(str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path"))
        # Never echo the offending input back (could be large or hostile).
        out.append({"field": loc or "request", "message": str(err.get("msg", "invalid value"))[:200]})
    return out


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(DomainError)
    async def _domain(_: Request, exc: DomainError) -> JSONResponse:
        return JSONResponse(
            error_body(exc.status, exc.message, exc.fields, **exc.extra), status_code=exc.status, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(error_body(400, "Malformed request.", _field_errors(exc)), status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return JSONResponse(error_body(exc.status_code, message), status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error")
        return JSONResponse(
            error_body(500, "Unexpected server error. Quote the correlation ID when reporting it."), status_code=500
        )

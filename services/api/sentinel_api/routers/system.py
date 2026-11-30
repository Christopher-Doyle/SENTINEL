"""Health, dashboard statistics, audit log, settings view and the SSE stream."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from sentinel_api.config import VERSION, get_settings
from sentinel_api.db import get_db, session_scope
from sentinel_api.errors import DomainError
from sentinel_api.models import AuditLog
from sentinel_api.schemas import AuditPage
from sentinel_api.security import SESSION_COOKIE, SessionDep, lookup_session
from sentinel_api.services.audit import stream_bounds, stream_since
from sentinel_api.services.runtime import Runtime
from sentinel_api.services.stats import overview

router = APIRouter(tags=["system"])
DB = Annotated[Session, Depends(get_db)]
HEARTBEAT_SECONDS = 15.0
POLL_SECONDS = 1.0
SESSION_RECHECK_SECONDS = 60.0


def runtime_info(runtime: Runtime) -> dict[str, Any]:
    s = runtime.stats
    return {
        "worker_status": s.status,
        "queue_depth_events": runtime.queue_depth,
        "queue_capacity_events": runtime.settings.max_queue_events,
        "pending_imports": runtime.job_queue.qsize(),
        "batches_processed": s.batches,
        "events_accepted": s.events_accepted,
        "events_duplicate": s.events_duplicate,
        "events_rejected": s.events_rejected,
        "failures": s.failures,
        "worker_restarts": s.restarts,
        "last_batch_at": s.last_batch_at,
        "last_error": s.last_error,
        "replay_active": bool(runtime.replay and runtime.replay.task and not runtime.replay.task.done()),
        "sse_clients": runtime.sse_clients,
    }


@router.get("/health", summary="Liveness: the process is up")
def health() -> dict[str, Any]:
    settings = get_settings()
    return {"status": "ok", "version": VERSION, "build_sha": settings.build_sha}


@router.get("/health/ready", summary="Readiness: database and worker status")
async def ready(request: Request) -> JSONResponse:
    runtime: Runtime = request.app.state.runtime
    db_ok = True
    try:

        def ping() -> None:
            with session_scope() as db:
                db.execute(text("SELECT 1"))

        await asyncio.wait_for(asyncio.to_thread(ping), timeout=5)
    except Exception:
        db_ok = False
    worker_ok = runtime.stats.status in ("running", "starting")
    status = "ready" if db_ok and worker_ok else "degraded"
    body = {
        "status": status,
        "version": VERSION,
        "build_sha": runtime.settings.build_sha,
        "checks": {"database": "ok" if db_ok else "unavailable", "worker": runtime.stats.status},
        "queue_depth_events": runtime.queue_depth,
        "uptime_seconds": int((datetime.now(UTC) - runtime.started_at).total_seconds()),
    }
    return JSONResponse(body, status_code=200 if status == "ready" else 503)


@router.get("/api/v1/stats/overview", summary="Dashboard aggregates computed from stored data")
def stats_overview(_: SessionDep, db: DB, request: Request, range: Literal["1h", "24h", "7d"] = "1h") -> dict[str, Any]:
    return overview(db, range, runtime_info(request.app.state.runtime))


@router.get("/api/v1/system", summary="Effective (non-secret) configuration and runtime status")
def system_info(_: SessionDep, request: Request) -> dict[str, Any]:
    settings = get_settings()
    runtime: Runtime = request.app.state.runtime
    return {
        "version": VERSION,
        "build_sha": settings.build_sha,
        "app_env": settings.app_env,
        "bind": {"host": settings.app_host, "port": settings.app_port, "loopback_only": settings.is_loopback},
        "demo_mode": settings.demo_mode,
        "retention_days": settings.retention_days,
        "limits": {
            "max_upload_mb": settings.max_upload_mb,
            "max_rows_per_import": settings.max_rows_per_import,
            "max_line_bytes": settings.max_line_bytes,
            "batch_size": settings.batch_size,
            "max_queue_events": settings.max_queue_events,
            "max_pending_imports": settings.max_pending_imports,
            "max_stored_events": settings.max_stored_events,
            "max_sse_clients": settings.max_sse_clients,
        },
        "auth": {
            "mode": "owner access token + server-side session",
            "generated_token": runtime_token_generated(request),
        },
        "runtime": runtime_info(runtime),
        "privacy": {
            "outbound_telemetry": False,
            "geolocation_lookups": False,
            "export_masking_default": True,
        },
    }


def runtime_token_generated(request: Request) -> bool:
    return bool(getattr(request.app.state, "token_generated", False))


@router.get("/api/v1/audit", response_model=AuditPage, summary="Append-only system audit log")
def audit_log(
    _: SessionDep,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    action: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    stmt = select(AuditLog)
    count = select(func.count()).select_from(AuditLog)
    if action:
        stmt, count = stmt.where(AuditLog.action == action), count.where(AuditLog.action == action)
    rows = db.scalars(stmt.order_by(AuditLog.created_at.desc(), AuditLog.id).limit(limit).offset(offset))
    items = [
        {
            "id": r.id,
            "created_at": r.created_at,
            "actor": r.actor,
            "action": r.action,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "details": r.details_json,
            "correlation_id": r.correlation_id,
        }
        for r in rows
    ]
    return {"items": items, "total": int(db.scalar(count) or 0)}


def _format_sse(row: Any) -> str:
    payload = {
        "id": row.id,
        "type": row.type,
        "occurred_at": row.occurred_at.isoformat(),
        "resource_id": row.resource_id,
        "payload": row.payload,
    }
    return f"id: {row.id}\ndata: {json.dumps(payload, default=str)}\n\n"


@router.get("/api/v1/stream", summary="Server-Sent Events: incident/event summaries", response_class=StreamingResponse)
async def stream(
    request: Request, _: SessionDep, cursor: Annotated[int | None, Query(ge=0)] = None
) -> StreamingResponse:
    runtime: Runtime = request.app.state.runtime
    if runtime.sse_clients >= runtime.settings.max_sse_clients:
        raise DomainError(503, "Too many live connections. Close other tabs and retry.", headers={"Retry-After": "10"})
    header = request.headers.get("last-event-id", "")
    last_id = int(header) if header.isdigit() and len(header) < 19 else cursor
    session_token = request.cookies.get(SESSION_COOKIE)

    def bounds() -> tuple[int, int]:
        with session_scope() as db:
            return stream_bounds(db)

    def fetch(after: int) -> list[Any]:
        with session_scope() as db:
            return stream_since(db, after)

    def session_valid() -> bool:
        with session_scope() as db:
            return lookup_session(db, session_token) is not None

    async def generator() -> AsyncIterator[str]:
        # Admission is decided here, where check and increment run with no await in
        # between (atomic on the event loop). The handler's earlier check gives the
        # common case a clean 503, but concurrent opens can all pass it together.
        if runtime.sse_clients >= runtime.settings.max_sse_clients:
            yield "retry: 10000\n\n"
            yield 'data: {"type":"stream.busy","payload":{}}\n\n'
            return
        runtime.sse_clients += 1
        try:
            low, high = await asyncio.to_thread(bounds)
            yield "retry: 3000\n\n"
            if last_id is None:
                position = high
                hello = {
                    "type": "stream.hello",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "resource_id": None,
                    "payload": {"cursor": high},
                    "id": high,
                }
                yield f"id: {high}\ndata: {json.dumps(hello)}\n\n"
            elif last_id < low - 1 or last_id > high:
                position = high
                resync = {
                    "type": "stream.resync",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "resource_id": None,
                    "payload": {"reason": "history expired; reload snapshot", "cursor": high},
                    "id": high,
                }
                yield f"id: {high}\ndata: {json.dumps(resync)}\n\n"
            else:
                position = last_id
            last_beat = last_check = time.monotonic()
            while not await request.is_disconnected():
                try:
                    rows = await asyncio.to_thread(fetch, position)
                except Exception:
                    rows = []
                    yield ": database unavailable\n\n"
                for row in rows:
                    position = row.id
                    yield _format_sse(row)
                now = time.monotonic()
                if now - last_beat >= HEARTBEAT_SECONDS:
                    last_beat = now
                    yield ": ping\n\n"
                if now - last_check >= SESSION_RECHECK_SECONDS:
                    last_check = now
                    if not await asyncio.to_thread(session_valid):
                        yield 'data: {"type":"stream.unauthorized","payload":{}}\n\n'
                        return
                await asyncio.sleep(POLL_SECONDS if not rows else 0.05)
        finally:
            runtime.sse_clients -= 1

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )

"""Data sources: file import, synthetic replay and purge controls."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile

from sentinel_api.config import get_settings
from sentinel_api.db import get_db, session_scope
from sentinel_api.errors import DomainError, not_found
from sentinel_api.models import Event, ImportJob, ImportReject, Source
from sentinel_api.schemas import (
    ImportAccepted,
    ImportJobDetail,
    ImportJobOut,
    LocalFileOut,
    LocalImportRequest,
    PurgeRequest,
    PurgeResult,
    ReplayOut,
    ReplayStartRequest,
    ReplayState,
    SourceOut,
)
from sentinel_api.security import OWNER, MutationDep, SessionDep, enforce_rate_limit, import_limiter
from sentinel_api.services.audit import audit, publish
from sentinel_api.services.ingestion import (
    detect_format,
    list_local_imports,
    resolve_local_import,
    sanitise_filename,
    sniff_content,
)
from sentinel_api.services.pipeline import storage_used
from sentinel_api.services.runtime import Runtime, replay_status
from sentinel_api.services.workflow import purge
from sentinel_detector.synthetic import describe_scenarios

router = APIRouter(prefix="/api/v1", tags=["sources"])
SNIFF_BYTES = 8192
DB = Annotated[Session, Depends(get_db)]


def rows_to_dict(rows: Any) -> dict[Any, Any]:
    return {row[0]: row[1] for row in rows}


def get_runtime(request: Request) -> Runtime:
    return request.app.state.runtime  # type: ignore[no-any-return]


RuntimeDep = Annotated[Runtime, Depends(get_runtime)]


def _check_storage(max_events: int) -> None:
    with session_scope() as db:
        if storage_used(db) >= max_events:
            raise DomainError(503, "Event storage limit reached. Purge data or raise MAX_STORED_EVENTS.")


def _create_job(job_id: uuid.UUID, label: str, origin: str, fmt: str, size: int, digest: str) -> None:
    with session_scope() as db:
        source = Source(kind="file_import", label=label[:200], authorised=True, is_demo=False)
        db.add(source)
        db.flush()
        db.add(
            ImportJob(
                id=job_id,
                source_id=source.id,
                origin=origin,
                filename=label,
                file_format=fmt,
                size_bytes=size,
                sha256=digest,
                status="queued",
            )
        )
        audit(
            db,
            "import.queued",
            target_type="import_job",
            target_id=str(job_id),
            details={"filename": label, "origin": origin, "size_bytes": size, "sha256": digest, "consent": True},
        )
        publish(db, "import.status", str(job_id), {"status": "queued", "filename": label})


def _fail_job(job_id: uuid.UUID, message: str) -> None:
    with session_scope() as db:
        job = db.get(ImportJob, job_id)
        if job:
            job.status = "failed"
            job.error = message


@router.post(
    "/sources/import",
    status_code=202,
    response_model=ImportAccepted,
    summary="Upload a JSONL/CSV telemetry file (explicit consent required)",
)
async def import_upload(request: Request, _: MutationDep, runtime: RuntimeDep) -> ImportAccepted:
    settings = get_settings()
    enforce_rate_limit(import_limiter, request)
    runtime.ensure_capacity()
    if runtime.job_queue.full():
        raise DomainError(
            429, "The import queue is full. Wait for current imports to finish.", headers={"Retry-After": "10"}
        )
    form = await request.form(max_files=1, max_fields=4, max_part_size=1024)
    try:
        consent = form.get("consent")
        upload = form.get("file")
        if consent != "true":
            raise DomainError(
                422,
                "Confirm that you are authorised to import this telemetry.",
                fields=[{"field": "consent", "message": "explicit consent is required"}],
            )
        if not isinstance(upload, UploadFile) or not upload.filename:
            raise DomainError(400, "Attach a .jsonl or .csv file.", fields=[{"field": "file", "message": "required"}])
        label = sanitise_filename(upload.filename)
        fmt = detect_format(label)
        head = await upload.read(SNIFF_BYTES)
        sniff_content(head, fmt)
        await asyncio.to_thread(_check_storage, settings.max_stored_events)
        job_id = uuid.uuid4()
        settings.uploads_dir.mkdir(parents=True, exist_ok=True)
        dest = settings.uploads_dir / f"{job_id}.part"
        digest = hashlib.sha256()
        size = 0
        try:
            with dest.open("xb") as out:
                chunk = head
                while chunk:
                    size += len(chunk)
                    if size > settings.max_upload_bytes:
                        raise DomainError(413, f"File exceeds the {settings.max_upload_mb} MB import limit.")
                    digest.update(chunk)
                    out.write(chunk)
                    chunk = await upload.read(1024 * 1024)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
    finally:
        await form.close()
    await asyncio.to_thread(_create_job, job_id, label, "upload", fmt, size, digest.hexdigest())
    try:
        runtime.submit_import(job_id)
    except DomainError:
        dest.unlink(missing_ok=True)
        await asyncio.to_thread(_fail_job, job_id, "Rejected: import queue full.")
        raise
    return ImportAccepted(import_job_id=job_id, status="queued")


@router.get(
    "/sources/local-files",
    response_model=list[LocalFileOut],
    summary="Files available in the permitted local import directory",
)
def local_files(_: SessionDep) -> list[LocalFileOut]:
    settings = get_settings()
    return [
        LocalFileOut(filename=n, size_bytes=s, file_format=f) for n, s, f in list_local_imports(settings.imports_dir)
    ]


def _prepare_local(filename: str) -> tuple[Path, str, int, str]:
    """Resolve, size-check and sniff a local import file (blocking I/O; run in a thread)."""
    settings = get_settings()
    path = resolve_local_import(settings.imports_dir, filename)
    fmt = detect_format(path.name)
    size = path.stat().st_size
    if size > settings.max_upload_bytes:
        raise DomainError(413, f"File exceeds the {settings.max_upload_mb} MB import limit.")
    with path.open("rb") as fh:
        sniff_content(fh.read(SNIFF_BYTES), fmt)
    _check_storage(settings.max_stored_events)
    return path, fmt, size, hashlib.sha256(path.read_bytes()).hexdigest()


@router.post(
    "/sources/import-local",
    status_code=202,
    response_model=ImportAccepted,
    summary="Import a file from the permitted local import directory",
)
async def import_local(
    body: LocalImportRequest, request: Request, _: MutationDep, runtime: RuntimeDep
) -> ImportAccepted:
    enforce_rate_limit(import_limiter, request)
    runtime.ensure_capacity()
    if runtime.job_queue.full():
        raise DomainError(
            429, "The import queue is full. Wait for current imports to finish.", headers={"Retry-After": "10"}
        )
    path, fmt, size, digest = await asyncio.to_thread(_prepare_local, body.filename)
    job_id = uuid.uuid4()
    await asyncio.to_thread(_create_job, job_id, path.name, "local", fmt, size, digest)
    try:
        runtime.submit_import(job_id)
    except DomainError:
        await asyncio.to_thread(_fail_job, job_id, "Rejected: import queue full.")
        raise
    return ImportAccepted(import_job_id=job_id, status="queued")


@router.get("/sources/imports", response_model=list[ImportJobOut], summary="Import history")
def import_history(_: SessionDep, db: DB, limit: int = 50) -> list[Any]:
    limit = max(1, min(limit, 200))
    return list(db.scalars(select(ImportJob).order_by(ImportJob.created_at.desc()).limit(limit)))


@router.get("/sources/imports/{job_id}", response_model=ImportJobDetail, summary="Import job with rejected rows")
def import_detail(job_id: uuid.UUID, _: SessionDep, db: DB) -> dict[str, Any]:
    job = db.get(ImportJob, job_id)
    if job is None:
        raise not_found("Import job")
    rejects = list(
        db.scalars(
            select(ImportReject).where(ImportReject.import_job_id == job.id).order_by(ImportReject.line_no).limit(200)
        )
    )
    out = ImportJobOut.model_validate(job).model_dump()
    out["rejects"] = rejects
    out["rejects_truncated"] = job.rejected > len(rejects)
    return out


@router.get("/sources", response_model=list[SourceOut], summary="Telemetry sources")
def sources(_: SessionDep, db: DB) -> list[dict[str, Any]]:
    counts = rows_to_dict(db.execute(select(Event.source_id, func.count()).group_by(Event.source_id)).all())
    rows = db.scalars(select(Source).order_by(Source.created_at.desc()).limit(200))
    return [
        {
            "id": r.id,
            "kind": r.kind,
            "label": r.label,
            "authorised": r.authorised,
            "is_demo": r.is_demo,
            "created_at": r.created_at,
            "event_count": int(counts.get(r.id, 0)),
        }
        for r in rows
    ]


# --- replay ----------------------------------------------------------------------------


def _replay_out(run: Any) -> ReplayOut:
    return ReplayOut(
        replay_id=run.id,
        status=run.status,
        scenario=run.scenario,
        seed=run.seed,
        speed=run.speed,
        events_total=run.events_total,
        events_emitted=run.events_emitted,
        started_at=run.started_at,
        finished_at=run.finished_at,
        error=run.error,
    )


@router.get("/replay", response_model=ReplayState, summary="Replay status and available scenarios")
def replay_state(_: SessionDep, db: DB, runtime: RuntimeDep) -> ReplayState:
    current, recent = replay_status(db, runtime)
    return ReplayState(
        current=_replay_out(current) if current else None,
        recent=[_replay_out(r) for r in recent],
        scenarios=describe_scenarios(),
    )  # type: ignore[arg-type]


@router.post("/replay/start", status_code=202, summary="Start seeded synthetic replay")
async def replay_start(body: ReplayStartRequest, _: MutationDep, runtime: RuntimeDep) -> dict[str, Any]:
    if not runtime.settings.demo_mode:
        raise DomainError(403, "Synthetic replay is disabled on this instance (DEMO_MODE=false).")
    runtime.ensure_capacity()
    await asyncio.to_thread(_check_storage, runtime.settings.max_stored_events)
    replay_id = await runtime.start_replay(body.scenario, body.seed, body.speed)
    return {"replay_id": replay_id, "status": "running"}


@router.post("/replay/stop", status_code=202, summary="Stop the running replay")
async def replay_stop(_: MutationDep, runtime: RuntimeDep) -> dict[str, Any]:
    replay_id = await runtime.stop_replay()
    return {"replay_id": replay_id, "status": "stopped"}


@router.post("/replay/pause", status_code=202, summary="Pause the running replay")
async def replay_pause(_: MutationDep, runtime: RuntimeDep) -> dict[str, Any]:
    replay_id = await runtime.pause_replay(True)
    return {"replay_id": replay_id, "status": "paused"}


@router.post("/replay/resume", status_code=202, summary="Resume a paused replay")
async def replay_resume(_: MutationDep, runtime: RuntimeDep) -> dict[str, Any]:
    replay_id = await runtime.pause_replay(False)
    return {"replay_id": replay_id, "status": "running"}


# --- purge -----------------------------------------------------------------------------


@router.post("/data/purge", response_model=PurgeResult, summary="Permanently delete demo/imported data")
def data_purge(body: PurgeRequest, _: MutationDep, db: DB, request: Request) -> dict[str, Any]:
    runtime: Runtime = request.app.state.runtime
    if runtime.replay and runtime.replay.task and not runtime.replay.task.done() and body.scope in ("demo", "all"):
        raise DomainError(409, "Stop the running replay before purging demo data.")
    if runtime.pending_events and body.scope in ("imported", "all"):
        raise DomainError(409, "Wait for queued imports to finish before purging imported data.")
    return purge(db, body.scope, body.confirm, OWNER)

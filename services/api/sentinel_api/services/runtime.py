"""Bounded in-process event pipeline, import worker and replay engine.

Topology (spec section 04, "Bounded asyncio queue in one-machine v1")::

    upload/local import -> job_queue (max N jobs) -> import worker -+
                                                                    +-> batch_queue (10,000 events)
    seeded replay producer ------------------------------------------+     -> pipeline worker -> PostgreSQL

* Producers ``await`` on a full batch queue (backpressure); the HTTP layer
  refuses new imports with 429 when the job queue is full.
* The single pipeline consumer processes one batch per transaction in a
  worker thread, retrying transient database failures before giving up.
* Every task is supervised and restarted after unexpected errors.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, exists, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from sentinel_api.config import Settings
from sentinel_api.db import session_scope
from sentinel_api.errors import DomainError
from sentinel_api.models import AnalystSession, DetectionEvent, Event, ImportJob, ReplayRun, Source
from sentinel_api.services.audit import audit, prune_stream, publish, rowcount
from sentinel_api.services.ingestion import iter_file
from sentinel_api.services.pipeline import Batch, RawItem, process_batch
from sentinel_detector.synthetic import SCENARIO_DURATION, SCENARIOS, generate

logger = logging.getLogger("sentinel.runtime")

RETRY_DELAYS = (0.5, 1.5, 4.0)
TICK_SECONDS = 0.25
BASE_REPLAY_SECONDS = 30.0  # at speed 1.0 a 30-minute scenario replays in ~30 seconds


@dataclass(slots=True)
class FinalizeImport:
    job_id: uuid.UUID
    error: str | None = None


@dataclass(slots=True)
class FinalizeReplay:
    replay_id: uuid.UUID
    status: str


QueueItem = Batch | FinalizeImport | FinalizeReplay


@dataclass(slots=True)
class ReplayHandle:
    replay_id: uuid.UUID
    task: asyncio.Task[None] | None = None
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    running: asyncio.Event = field(default_factory=asyncio.Event)  # set = not paused


@dataclass(slots=True)
class WorkerStats:
    status: str = "starting"
    batches: int = 0
    events_accepted: int = 0
    events_duplicate: int = 0
    events_rejected: int = 0
    failures: int = 0
    restarts: int = 0
    last_batch_at: datetime | None = None
    last_error: str | None = None


class Runtime:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.batch_queue: asyncio.Queue[QueueItem] = asyncio.Queue(maxsize=settings.queue_batches)
        self.job_queue: asyncio.Queue[uuid.UUID] = asyncio.Queue(maxsize=settings.max_pending_imports)
        self.pending_events = 0
        self.stats = WorkerStats()
        self.replay: ReplayHandle | None = None
        self.sse_clients = 0
        self.started_at = datetime.now(UTC)
        self._tasks: list[asyncio.Task[None]] = []
        self._replay_lock = asyncio.Lock()

    # -- lifecycle --------------------------------------------------------------
    async def start(self) -> None:
        await asyncio.to_thread(self.recover_interrupted)
        self._tasks = [
            asyncio.create_task(self._supervise("pipeline", self._pipeline_worker), name="pipeline"),
            asyncio.create_task(self._supervise("imports", self._import_worker), name="imports"),
            asyncio.create_task(self._supervise("maintenance", self._maintenance), name="maintenance"),
        ]
        self.stats.status = "running"

    async def stop(self) -> None:
        if self.replay and self.replay.task:
            self.replay.stop.set()
            self.replay.running.set()
            self.replay.task.cancel()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self.stats.status = "stopped"
        try:
            await asyncio.to_thread(self.recover_interrupted)
        except Exception:  # pragma: no cover - database may already be gone
            logger.warning("could not mark interrupted work during shutdown")

    def recover_interrupted(self) -> None:
        """Mark work left unfinished by a previous process as interrupted (restart safety)."""
        now = datetime.now(UTC)
        with session_scope() as db:
            interrupted = db.execute(
                update(ImportJob)
                .where(ImportJob.status.in_(("queued", "running")))
                .values(
                    status="interrupted",
                    finished_at=now,
                    error="Interrupted by application restart. Re-importing is safe: duplicates are ignored.",
                )
                .returning(ImportJob.id, ImportJob.origin)
            ).all()
            jobs = len(interrupted)
            runs = rowcount(
                db.execute(
                    update(ReplayRun)
                    .where(ReplayRun.status.in_(("running", "paused")))
                    .values(status="interrupted", finished_at=now, error="Interrupted by application restart.")
                )
            )
            if jobs or runs:
                audit(db, "runtime.recovered", actor="system", details={"imports": jobs, "replays": runs})
        # The upload copies of interrupted jobs are never read again; re-importing uploads a new copy.
        for job_id, origin in interrupted:
            if origin == "upload":
                (self.settings.uploads_dir / f"{job_id}.part").unlink(missing_ok=True)

    async def _supervise(self, name: str, factory: Callable[[], Awaitable[None]]) -> None:
        delay = 1.0
        while True:
            try:
                await factory()
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.stats.restarts += 1
                self.stats.last_error = f"{name}: {type(exc).__name__}"
                logger.exception("worker %s crashed; restarting in %.0fs", name, delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30.0)

    # -- queues -------------------------------------------------------------------
    @property
    def queue_depth(self) -> int:
        return self.pending_events

    async def enqueue_batch(self, batch: Batch) -> None:
        await self.batch_queue.put(batch)  # waits when full: backpressure
        self.pending_events += len(batch.items)

    def submit_import(self, job_id: uuid.UUID) -> None:
        try:
            self.job_queue.put_nowait(job_id)
        except asyncio.QueueFull as exc:
            raise DomainError(
                429,
                "The import queue is full. Wait for current imports to finish, then retry.",
                headers={"Retry-After": "10"},
            ) from exc

    def ensure_capacity(self) -> None:
        if self.pending_events >= self.settings.max_queue_events:
            raise DomainError(503, "The ingestion pipeline is saturated. Retry shortly.", headers={"Retry-After": "5"})

    # -- pipeline worker ------------------------------------------------------------
    async def _pipeline_worker(self) -> None:
        while True:
            item = await self.batch_queue.get()
            try:
                if isinstance(item, Batch):
                    await self._process_with_retry(item)
                elif isinstance(item, FinalizeImport):
                    await asyncio.to_thread(self._finalize_import, item)
                else:
                    await asyncio.to_thread(self._finalize_replay, item)
            finally:
                if isinstance(item, Batch):
                    self.pending_events = max(0, self.pending_events - len(item.items))
                self.batch_queue.task_done()

    async def _process_with_retry(self, batch: Batch) -> None:
        for attempt, delay in enumerate((*RETRY_DELAYS, None)):
            try:
                result = await asyncio.to_thread(self._process_sync, batch)
                self.stats.batches += 1
                self.stats.events_accepted += result.accepted
                self.stats.events_duplicate += result.duplicates
                self.stats.events_rejected += result.rejected
                self.stats.last_batch_at = datetime.now(UTC)
                self.stats.status = "running"
                return
            except OperationalError as exc:
                self.stats.status = "degraded"
                self.stats.last_error = "database unavailable"
                if delay is None:
                    self.stats.failures += 1
                    logger.error("batch failed after %d attempts: %s", attempt + 1, type(exc).__name__)
                    await asyncio.to_thread(self._mark_batch_failed, batch, "Database unavailable; batch not stored.")
                    return
                await asyncio.sleep(delay)
            except Exception as exc:
                self.stats.failures += 1
                self.stats.last_error = f"batch: {type(exc).__name__}"
                logger.exception("batch processing failed")
                await asyncio.to_thread(self._mark_batch_failed, batch, "Processing error; see server logs.")
                return

    def _process_sync(self, batch: Batch) -> Any:
        with session_scope() as db:
            return process_batch(db, batch)

    def _mark_batch_failed(self, batch: Batch, message: str) -> None:
        try:
            with session_scope() as db:
                if batch.import_job_id:
                    db.execute(update(ImportJob).where(ImportJob.id == batch.import_job_id).values(error=message[:500]))
                if batch.replay_id:
                    db.execute(update(ReplayRun).where(ReplayRun.id == batch.replay_id).values(error=message[:500]))
        except Exception:
            logger.warning("could not record batch failure")

    # -- imports ----------------------------------------------------------------------
    async def _import_worker(self) -> None:
        while True:
            job_id = await self.job_queue.get()
            try:
                await self._run_import(job_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception("import %s failed", job_id)
                await self.enqueue_final(FinalizeImport(job_id, f"Import failed: {type(exc).__name__}"))
            finally:
                self.job_queue.task_done()

    async def enqueue_final(self, item: FinalizeImport | FinalizeReplay) -> None:
        await self.batch_queue.put(item)

    def _job_context(self, job_id: uuid.UUID) -> tuple[Path, str, uuid.UUID, str] | None:
        with session_scope() as db:
            job = db.get(ImportJob, job_id)
            if job is None or job.status != "queued":
                return None
            job.status = "running"
            job.started_at = datetime.now(UTC)
            publish(db, "import.status", str(job.id), {"status": "running", "filename": job.filename})
            path = (
                self.settings.uploads_dir / f"{job.id}.part"
                if job.origin == "upload"
                else (self.settings.imports_dir / job.filename)
            )
            return path, job.file_format, job.source_id, job.origin

    async def _run_import(self, job_id: uuid.UUID) -> None:
        ctx = await asyncio.to_thread(self._job_context, job_id)
        if ctx is None:
            return
        path, fmt, source_id, origin = ctx
        items: Iterator[RawItem] = iter_file(path, fmt, self.settings.max_line_bytes, self.settings.max_rows_per_import)
        size = self.settings.batch_size
        error: str | None = None

        def next_chunk() -> list[RawItem]:
            chunk: list[RawItem] = []
            for item in items:
                chunk.append(item)
                if len(chunk) >= size:
                    break
            return chunk

        try:
            while True:
                chunk = await asyncio.to_thread(next_chunk)
                if not chunk:
                    break
                if chunk[-1].parse_error and chunk[-1].parse_error[0] == "file":
                    error = chunk[-1].parse_error[1]
                await self.enqueue_batch(
                    Batch(
                        source_id=source_id, source_kind="file_import", is_demo=False, items=chunk, import_job_id=job_id
                    )
                )
        except OSError as exc:
            error = f"Could not read import file ({type(exc).__name__})."
        finally:
            if origin == "upload":
                await asyncio.to_thread(path.unlink, True)
        await self.enqueue_final(FinalizeImport(job_id, error))

    def _finalize_import(self, item: FinalizeImport) -> None:
        with session_scope() as db:
            job = db.get(ImportJob, item.job_id)
            if job is None:
                return
            if item.error:
                job.error = item.error[:500]
            if job.status in ("queued", "running"):
                job.status = "failed" if item.error and job.accepted == 0 and job.rows_total == 0 else "completed"
            job.finished_at = datetime.now(UTC)
            audit(
                db,
                "import.completed",
                actor="system",
                target_type="import_job",
                target_id=str(job.id),
                details={
                    "accepted": job.accepted,
                    "duplicates": job.duplicates,
                    "rejected": job.rejected,
                    "status": job.status,
                },
            )
            publish(
                db,
                "import.status",
                str(job.id),
                {
                    "status": job.status,
                    "filename": job.filename,
                    "accepted": job.accepted,
                    "duplicates": job.duplicates,
                    "rejected": job.rejected,
                },
            )

    # -- replay ------------------------------------------------------------------------
    async def start_replay(self, scenario: str, seed: int, speed: float) -> uuid.UUID:
        async with self._replay_lock:
            if self.replay and self.replay.task and not self.replay.task.done():
                raise DomainError(409, "A replay is already running. Stop it before starting another.")
            start = (datetime.now(UTC) - SCENARIO_DURATION).replace(microsecond=0)
            events = generate(scenario, seed, start)
            replay_id = await asyncio.to_thread(self._create_replay, scenario, seed, speed, len(events))
            handle = ReplayHandle(replay_id=replay_id)
            handle.running.set()
            handle.task = asyncio.create_task(self._replay_task(handle, scenario, events, speed))
            self.replay = handle
            return replay_id

    def _create_replay(self, scenario: str, seed: int, speed: float, total: int) -> uuid.UUID:
        with session_scope() as db:
            source = db.scalar(
                select(Source).where(Source.kind == "synthetic", Source.label == f"Synthetic replay: {scenario}")
            )
            if source is None:
                source = Source(kind="synthetic", label=f"Synthetic replay: {scenario}", authorised=True, is_demo=True)
                db.add(source)
                db.flush()
            run = ReplayRun(
                source_id=source.id, scenario=scenario, seed=seed, speed=speed, status="running", events_total=total
            )
            db.add(run)
            db.flush()
            audit(
                db,
                "replay.started",
                target_type="replay",
                target_id=str(run.id),
                details={"scenario": scenario, "seed": seed, "speed": speed, "events": total},
            )
            publish(db, "replay.status", str(run.id), {"status": "running", "scenario": scenario, "total": total})
            return run.id

    async def _replay_task(self, handle: ReplayHandle, scenario: str, events: list[Any], speed: float) -> None:
        factor = BASE_REPLAY_SECONDS / (SCENARIO_DURATION.total_seconds() * speed)
        source_id = await asyncio.to_thread(self._replay_source, handle.replay_id)
        origin = time.monotonic()
        paused_total = 0.0
        index = 0
        status = "completed"
        try:
            while index < len(events):
                if handle.stop.is_set():
                    status = "stopped"
                    break
                if not handle.running.is_set():
                    pause_start = time.monotonic()
                    await handle.running.wait()
                    paused_total += time.monotonic() - pause_start
                    continue
                elapsed = time.monotonic() - origin - paused_total
                chunk: list[RawItem] = []
                while index < len(events) and len(chunk) < self.settings.batch_size:
                    ev = events[index]
                    if ev.offset_seconds * factor > elapsed + TICK_SECONDS:
                        break
                    chunk.append(RawItem(index + 1, ev.record, dedupe_key=ev.dedupe_key))
                    index += 1
                if chunk:
                    await self.enqueue_batch(
                        Batch(
                            source_id=source_id,
                            source_kind="synthetic",
                            is_demo=True,
                            items=chunk,
                            replay_id=handle.replay_id,
                        )
                    )
                else:
                    try:
                        await asyncio.wait_for(handle.stop.wait(), timeout=TICK_SECONDS)
                    except TimeoutError:
                        pass
        except asyncio.CancelledError:
            status = "interrupted"
            raise
        finally:
            if status != "interrupted":
                await self.enqueue_final(FinalizeReplay(handle.replay_id, status))

    def _replay_source(self, replay_id: uuid.UUID) -> uuid.UUID:
        with session_scope() as db:
            run = db.get(ReplayRun, replay_id)
            assert run is not None
            return run.source_id

    def _finalize_replay(self, item: FinalizeReplay) -> None:
        with session_scope() as db:
            run = db.get(ReplayRun, item.replay_id)
            if run is None:
                return
            if run.status in ("running", "paused"):
                run.status = item.status
            run.finished_at = datetime.now(UTC)
            publish(
                db,
                "replay.status",
                str(run.id),
                {
                    "status": run.status,
                    "scenario": run.scenario,
                    "emitted": run.events_emitted,
                    "total": run.events_total,
                },
            )

    async def stop_replay(self) -> uuid.UUID:
        handle = self.replay
        if handle is None or handle.task is None or handle.task.done():
            raise DomainError(409, "No replay is currently running.")
        handle.stop.set()
        handle.running.set()
        await asyncio.to_thread(self._set_replay_status, handle.replay_id, "stopped", "replay.stopped")
        return handle.replay_id

    async def pause_replay(self, pause: bool) -> uuid.UUID:
        handle = self.replay
        if handle is None or handle.task is None or handle.task.done():
            raise DomainError(409, "No replay is currently running.")
        if pause:
            handle.running.clear()
        else:
            handle.running.set()
        status = "paused" if pause else "running"
        await asyncio.to_thread(
            self._set_replay_status, handle.replay_id, status, "replay.paused" if pause else "replay.resumed"
        )
        return handle.replay_id

    def _set_replay_status(self, replay_id: uuid.UUID, status: str, action: str) -> None:
        with session_scope() as db:
            run = db.get(ReplayRun, replay_id)
            if run is None:
                return
            if run.status in ("running", "paused"):
                run.status = status
                if status == "stopped":
                    run.finished_at = datetime.now(UTC)
            audit(db, action, target_type="replay", target_id=str(replay_id))
            publish(db, "replay.status", str(replay_id), {"status": run.status, "scenario": run.scenario})

    # -- maintenance -----------------------------------------------------------------
    async def _maintenance(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.run_maintenance)
            except OperationalError:
                logger.warning("maintenance skipped: database unavailable")
            await asyncio.sleep(300)

    def run_maintenance(self) -> dict[str, int]:
        """Retention (ST-N03): delete expired non-evidence events, stream rows and sessions."""
        cutoff = datetime.now(UTC) - timedelta(days=self.settings.retention_days)
        with session_scope() as db:
            events = rowcount(
                db.execute(
                    delete(Event).where(
                        Event.received_at < cutoff,
                        ~exists().where(DetectionEvent.event_id == Event.id),
                    )
                )
            )
            stream = prune_stream(db)
            sessions = rowcount(
                db.execute(
                    delete(AnalystSession).where(AnalystSession.expires_at < datetime.now(UTC) - timedelta(days=1))
                )
            )
            if events:
                audit(
                    db,
                    "retention.purged",
                    actor="system",
                    details={"events": events, "retention_days": self.settings.retention_days},
                )
            return {"events": int(events), "stream": stream, "sessions": int(sessions)}


def replay_status(db: Session, runtime: Runtime) -> tuple[ReplayRun | None, list[ReplayRun]]:
    recent = list(db.scalars(select(ReplayRun).order_by(ReplayRun.started_at.desc()).limit(10)))
    current = None
    if runtime.replay and runtime.replay.task and not runtime.replay.task.done():
        current = db.get(ReplayRun, runtime.replay.replay_id)
    return current, recent


def scenario_ids() -> list[str]:
    return list(SCENARIOS)

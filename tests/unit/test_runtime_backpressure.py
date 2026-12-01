"""ST-N03.3/N03.4: batch size, bounded queue and producer backpressure (no database needed).

The runtime's database-touching steps are replaced with fakes, so these tests exercise the real
queue, producer and consumer code paths quickly and deterministically.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from sentinel_api.config import Settings
from sentinel_api.errors import DomainError
from sentinel_api.services.pipeline import Batch, BatchResult, RawItem
from sentinel_api.services.runtime import FinalizeImport, FinalizeReplay, ReplayHandle, Runtime
from sentinel_detector.synthetic import SCENARIO_DURATION, generate


def make_batch(size: int) -> Batch:
    items = [RawItem(i + 1, {"kind": "system.info"}) for i in range(size)]
    return Batch(source_id=uuid.uuid4(), source_kind="file_import", is_demo=False, items=items)


def fake_process(runtime: Runtime) -> None:
    """Replace the database transaction with a no-op that 'accepts' every item."""

    def process(batch: Batch) -> BatchResult:
        return BatchResult(accepted=len(batch.items))

    runtime._process_sync = process  # type: ignore[method-assign]
    runtime._finalize_import = lambda item: None  # type: ignore[method-assign]
    runtime._finalize_replay = lambda item: None  # type: ignore[method-assign]


def queued_events(runtime: Runtime) -> int:
    """Events currently waiting inside the batch queue (excludes the batch being processed)."""
    return sum(len(item.items) for item in list(runtime.batch_queue._queue) if isinstance(item, Batch))  # type: ignore[attr-defined]


def write_jsonl(path: Path, rows: int) -> None:
    now = datetime.now(UTC).isoformat()
    path.write_text(
        "".join(
            json.dumps({"event_id": f"e{i}", "event_time": now, "kind": "system.info"}) + "\n" for i in range(rows)
        ),
        encoding="utf-8",
    )


def test_default_limits_are_500_event_batches_and_a_10000_event_queue() -> None:
    settings = Settings()
    assert settings.batch_size == 500
    assert settings.max_queue_events == 10_000
    runtime = Runtime(settings)
    # The queue holds batches; each holds at most batch_size events, so capacity is 10,000 events.
    assert runtime.batch_queue.maxsize == 20
    assert runtime.batch_queue.maxsize * settings.batch_size == 10_000


@pytest.mark.parametrize("override", [{"batch_size": 501}, {"batch_size": 0}, {"max_queue_events": 100_001}])
def test_limits_cannot_be_configured_past_their_bounds(override: dict[str, int]) -> None:
    with pytest.raises(ValidationError):
        Settings(**override)  # type: ignore[arg-type]


def test_producers_wait_when_the_queue_is_full() -> None:
    async def scenario() -> None:
        runtime = Runtime(Settings(batch_size=100, max_queue_events=500))
        fake_process(runtime)
        assert runtime.batch_queue.maxsize == 5
        for _ in range(5):
            await asyncio.wait_for(runtime.enqueue_batch(make_batch(100)), timeout=1)
        assert runtime.batch_queue.full() and runtime.queue_depth == queued_events(runtime) == 500

        blocked = asyncio.create_task(runtime.enqueue_batch(make_batch(100)))
        await asyncio.sleep(0.1)
        assert not blocked.done()  # the producer waits; nothing is dropped or over-admitted
        assert runtime.queue_depth == 500
        with pytest.raises(DomainError) as exc:
            runtime.ensure_capacity()  # new work is refused while saturated
        assert exc.value.status == 503 and exc.value.headers == {"Retry-After": "5"}

        consumer = asyncio.create_task(runtime._pipeline_worker())
        try:
            await asyncio.wait_for(blocked, timeout=5)
            await asyncio.wait_for(runtime.batch_queue.join(), timeout=5)
        finally:
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)
        assert runtime.queue_depth == 0
        assert runtime.stats.batches == 6 and runtime.stats.events_accepted == 600
        runtime.ensure_capacity()  # accepted again once drained

    asyncio.run(scenario())


def test_import_producer_splits_files_into_batches_of_at_most_batch_size(tmp_path: Path) -> None:
    path = tmp_path / "rows.jsonl"
    write_jsonl(path, 1234)
    runtime = Runtime(Settings())
    sizes: list[int] = []

    async def record(batch: Batch) -> None:
        sizes.append(len(batch.items))

    runtime._job_context = lambda job_id: (path, "jsonl", uuid.uuid4(), "local")  # type: ignore[method-assign]
    runtime.enqueue_batch = record  # type: ignore[method-assign]
    asyncio.run(runtime._run_import(uuid.uuid4()))
    assert sizes == [500, 500, 234]
    assert isinstance(runtime.batch_queue.get_nowait(), FinalizeImport)


def test_import_producer_waits_on_a_full_queue_until_the_pipeline_drains(tmp_path: Path) -> None:
    path = tmp_path / "rows.jsonl"
    write_jsonl(path, 1000)

    async def scenario() -> None:
        runtime = Runtime(Settings(batch_size=100, max_queue_events=500))
        fake_process(runtime)
        runtime._job_context = lambda job_id: (path, "jsonl", uuid.uuid4(), "local")  # type: ignore[method-assign]
        peak_queued = peak_pending = 0
        real_enqueue = runtime.enqueue_batch

        async def tracking_enqueue(batch: Batch) -> None:
            nonlocal peak_queued, peak_pending
            assert len(batch.items) <= 100
            await real_enqueue(batch)
            peak_queued = max(peak_queued, queued_events(runtime))
            peak_pending = max(peak_pending, runtime.queue_depth)

        runtime.enqueue_batch = tracking_enqueue  # type: ignore[method-assign]
        producer = asyncio.create_task(runtime._run_import(uuid.uuid4()))
        await asyncio.sleep(0.5)
        assert not producer.done()  # 1,000 rows cannot fit in a 500-event queue: the import waits
        assert runtime.queue_depth == 500 and runtime.batch_queue.full()

        consumer = asyncio.create_task(runtime._pipeline_worker())
        try:
            await asyncio.wait_for(producer, timeout=10)
            await asyncio.wait_for(runtime.batch_queue.join(), timeout=10)
        finally:
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)
        # The queue itself never holds more than its 500-event capacity. The reported depth also
        # counts the one batch the pipeline worker is processing, so it can exceed it by one batch.
        assert peak_queued <= 500
        assert peak_pending <= 500 + 100
        assert runtime.stats.events_accepted == 1000 and runtime.stats.batches == 10
        assert runtime.queue_depth == 0

    asyncio.run(scenario())


def test_replay_producer_batches_are_bounded_by_batch_size() -> None:
    runtime = Runtime(Settings(batch_size=50))
    events = generate("full-demo", 42, (datetime.now(UTC) - SCENARIO_DURATION).replace(microsecond=0))
    sizes: list[int] = []

    async def record(batch: Batch) -> None:
        sizes.append(len(batch.items))

    runtime._replay_source = lambda replay_id: uuid.uuid4()  # type: ignore[method-assign]
    runtime.enqueue_batch = record  # type: ignore[method-assign]

    async def scenario() -> None:
        handle = ReplayHandle(replay_id=uuid.uuid4())
        handle.running.set()
        await asyncio.wait_for(runtime._replay_task(handle, "full-demo", events, 1000.0), timeout=10)

    asyncio.run(scenario())
    assert sum(sizes) == len(events) == 401
    assert max(sizes) <= 50
    final: Any = runtime.batch_queue.get_nowait()
    assert isinstance(final, FinalizeReplay) and final.status == "completed"


def test_submit_import_refuses_with_429_when_the_job_queue_is_full() -> None:
    runtime = Runtime(Settings(max_pending_imports=1))
    runtime.submit_import(uuid.uuid4())
    with pytest.raises(DomainError) as exc:
        runtime.submit_import(uuid.uuid4())
    assert exc.value.status == 429 and exc.value.headers == {"Retry-After": "10"}
    assert runtime.job_queue.qsize() == 1

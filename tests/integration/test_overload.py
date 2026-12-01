"""ST-N03.4: overload is refused clearly (429 + Retry-After, 503) and leaves no partial work behind."""

from __future__ import annotations

import asyncio
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import FIXTURES, wait_for, wait_import
from tests.integration.test_ingestion_api import jsonl, recent, upload


def _rows(n: int, prefix: str) -> bytes:
    return jsonl(
        [{"event_id": f"{prefix}-{i}", "event_time": recent(i % 600), "kind": "system.info"} for i in range(n)]
    )


def _uploads(data_dir: Path) -> set[str]:
    folder = data_dir / "uploads"
    return {f.name for f in folder.iterdir()} if folder.is_dir() else set()


def _jobs(client: Any) -> list[dict[str, Any]]:
    return client.get("/api/v1/sources/imports").json()  # type: ignore[no-any-return]


def test_full_import_queue_is_refused_with_429_and_retry_after(
    authed: Any, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = authed.app.state.runtime
    full: asyncio.Queue[uuid.UUID] = asyncio.Queue(maxsize=1)
    full.put_nowait(uuid.uuid4())
    monkeypatch.setattr(runtime, "job_queue", full)
    shutil.copy(FIXTURES / "imports" / "sample-host-activity.csv", data_dir / "imports" / "hosts.csv")
    before = _uploads(data_dir)

    resp = upload(authed, "a.jsonl", _rows(5, "q"))
    assert resp.status_code == 429 and resp.headers["retry-after"] == "10"
    assert "import queue is full" in resp.json()["error"]["message"]
    local = authed.post("/api/v1/sources/import-local", json={"filename": "hosts.csv", "consent": True})
    assert local.status_code == 429 and local.headers["retry-after"] == "10"
    assert _jobs(authed) == []  # refused before any job or upload file was created
    assert _uploads(data_dir) == before

    monkeypatch.undo()  # the queue has room again: the same request is accepted
    job = wait_import(authed, upload(authed, "a.jsonl", _rows(5, "q")).json()["import_job_id"])
    assert job["status"] == "completed" and job["accepted"] == 5


def test_saturated_pipeline_is_refused_with_503(authed: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Block the pipeline worker for real, fill it past MAX_QUEUE_EVENTS, then try to add more work."""
    runtime = authed.app.state.runtime
    monkeypatch.setattr(runtime.settings, "max_queue_events", 500)
    gate = threading.Event()
    real_process = runtime._process_sync

    def held(batch: Any) -> Any:
        gate.wait(timeout=60)
        return real_process(batch)

    monkeypatch.setattr(runtime, "_process_sync", held)
    try:
        first = upload(authed, "big.jsonl", _rows(1000, "sat"))
        assert first.status_code == 202
        wait_for(lambda: runtime.queue_depth >= 500, timeout=20)

        resp = upload(authed, "more.jsonl", _rows(5, "more"))
        assert resp.status_code == 503 and resp.headers["retry-after"] == "5"
        assert "saturated" in resp.json()["error"]["message"]
        local = authed.post("/api/v1/sources/import-local", json={"filename": "any.jsonl", "consent": True})
        assert local.status_code == 503 and local.headers["retry-after"] == "5"
        replay = authed.post("/api/v1/replay/start", json={"scenario": "baseline", "seed": 1, "speed": 10})
        assert replay.status_code == 503 and replay.headers["retry-after"] == "5"
        ready = authed.get("/health/ready").json()
        assert ready["queue_depth_events"] >= 500
        assert [j["filename"] for j in _jobs(authed)] == ["big.jsonl"]  # nothing else was queued
    finally:
        gate.set()
    job = wait_import(authed, first.json()["import_job_id"])
    assert job["status"] == "completed" and job["accepted"] == 1000  # the held work was not lost
    wait_for(lambda: runtime.queue_depth == 0, timeout=20)
    again = upload(authed, "more.jsonl", _rows(5, "more"))
    assert again.status_code == 202  # accepted once drained
    assert wait_import(authed, again.json()["import_job_id"])["accepted"] == 5


def test_stored_event_ceiling_refuses_imports_with_503(
    authed: Any, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = wait_import(authed, upload(authed, "first.jsonl", _rows(20, "cap")).json()["import_job_id"])
    assert job["accepted"] == 20
    monkeypatch.setattr(authed.app.state.runtime.settings, "max_stored_events", 20)  # ceiling now reached
    shutil.copy(FIXTURES / "imports" / "sample-host-activity.csv", data_dir / "imports" / "hosts.csv")
    before = _uploads(data_dir)

    resp = upload(authed, "second.jsonl", _rows(5, "over"))
    assert resp.status_code == 503 and "MAX_STORED_EVENTS" in resp.json()["error"]["message"]
    local = authed.post("/api/v1/sources/import-local", json={"filename": "hosts.csv", "consent": True})
    assert local.status_code == 503 and "storage limit" in local.json()["error"]["message"]
    assert [j["filename"] for j in _jobs(authed)] == ["first.jsonl"]
    assert _uploads(data_dir) == before  # the refused upload was not kept on disk
    assert authed.get("/api/v1/stats/overview").json()["totals"]["events"] == 20

    monkeypatch.setattr(authed.app.state.runtime.settings, "max_stored_events", 21)  # one slot free: accepted
    accepted = upload(authed, "second.jsonl", _rows(5, "over"))
    assert accepted.status_code == 202
    assert wait_import(authed, accepted.json()["import_job_id"])["accepted"] == 5

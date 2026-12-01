"""SG-10 failure scenarios and BR-04 restart behaviour (spec section 10).

* Database connection loss mid-batch: the app's own PostgreSQL backend is killed with
  ``pg_terminate_backend`` (via the owner connection) after a batch has done all its work but
  before it commits, so the commit fails exactly as it would during a database restart.
* Extreme cardinality: tens of thousands of distinct actors and assets in one import.
* Restart: the real application lifespan starts with unfinished work left behind by a crashed
  process, and again after a shutdown with a replay and an import in flight.
"""

from __future__ import annotations

import ipaddress
import time
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from tests.conftest import TEST_DB, login, wait_for, wait_import, wait_replay
from tests.integration.test_ingestion_api import jsonl, recent, upload


@pytest.fixture()
def app_engine(clean_db: None) -> Iterator[Any]:
    assert TEST_DB
    engine = create_engine(TEST_DB)
    yield engine
    engine.dispose()


def _scalar(engine: Any, sql: str, **params: Any) -> Any:
    with engine.connect() as c:
        return c.execute(text(sql), params).scalar()


def _workload(n: int) -> list[dict[str, Any]]:
    """n quiet events plus a brute-force burst (10 failures, one actor/IP) in the middle."""
    records: list[dict[str, Any]] = [
        {"event_id": f"ev-{i}", "event_time": recent(i % 1500), "kind": "system.info", "asset": f"srv-{i % 20}"}
        for i in range(n - 10)
    ]
    burst = [
        {
            "event_id": f"bf-{k}",
            "event_time": recent(600 + 5 * k),
            "kind": "auth.failure",
            "actor": "quinn.harper",
            "ip": "203.0.113.45",
            "asset": "vpn-gw",
        }
        for k in range(10)
    ]
    return records[: n // 2] + burst + records[n // 2 :]


def _kill_own_backend_after_work(
    monkeypatch: pytest.MonkeyPatch, owner_engine: Any, first_line: int, kills: int
) -> dict[str, int]:
    """Terminate the processing connection of the batch starting at ``first_line``, ``kills`` times."""
    from sentinel_api.services import runtime as runtime_mod

    real = runtime_mod.process_batch
    calls = {"process": 0, "killed": 0}

    def flaky(db: Any, batch: Any) -> Any:
        calls["process"] += 1
        result = real(db, batch)  # all inserts, detections and incidents done, not committed yet
        if batch.items[0].line_no == first_line and calls["killed"] < kills:
            pid = db.execute(text("SELECT pg_backend_pid()")).scalar_one()
            with owner_engine.connect() as c:
                assert c.execute(text("SELECT pg_terminate_backend(:pid, 5000)"), {"pid": pid}).scalar() is True
            calls["killed"] += 1
        return result

    monkeypatch.setattr(runtime_mod, "process_batch", flaky)
    return calls


def test_database_connection_loss_mid_batch_is_retried_without_loss_or_duplication(
    authed: Any, owner_engine: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _kill_own_backend_after_work(monkeypatch, owner_engine, first_line=501, kills=2)
    content = jsonl(_workload(1200))  # batches start at lines 1, 501 and 1001; the burst is in batch 2
    job = wait_import(authed, upload(authed, "restart.jsonl", content).json()["import_job_id"], timeout=60)

    assert calls["killed"] == 2 and calls["process"] == 3 + 2  # batch 2 needed two retries
    assert job["status"] == "completed" and job["error"] is None
    assert (job["rows_total"], job["accepted"], job["duplicates"], job["rejected"]) == (1200, 1200, 0, 0)
    with owner_engine.connect() as c:
        events, distinct = c.execute(text("SELECT count(*), count(DISTINCT fingerprint) FROM event")).one()
        assert events == distinct == 1200
        assert c.execute(text("SELECT count(*) FROM detection")).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM incident")).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM incident_action")).scalar() == 1
        # Rolled-back attempts left no notifications behind: one ingest.batch row per batch.
        assert c.execute(text("SELECT count(*) FROM stream_event WHERE type = 'ingest.batch'")).scalar() == 3
    runtime = authed.get("/api/v1/system").json()["runtime"]
    assert runtime["failures"] == 0 and runtime["worker_status"] == "running"
    assert runtime["batches_processed"] == 3 and runtime["events_accepted"] == 1200
    assert authed.get("/health/ready").status_code == 200


def test_database_outage_beyond_retries_fails_one_batch_and_reimport_recovers(
    authed: Any, owner_engine: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _kill_own_backend_after_work(monkeypatch, owner_engine, first_line=1, kills=4)
    content = jsonl(_workload(1200))
    job = wait_import(authed, upload(authed, "outage.jsonl", content).json()["import_job_id"], timeout=60)

    assert calls["killed"] == 4  # the first attempt plus all three retries failed
    assert "Database unavailable" in (job["error"] or "")
    assert job["accepted"] == 700 and job["rows_total"] == 700  # batch 1 (500 rows) was not stored
    runtime = authed.get("/api/v1/system").json()["runtime"]
    assert runtime["failures"] == 1 and runtime["worker_restarts"] == 0
    assert runtime["batches_processed"] == 2  # the worker carried on with the next batches

    monkeypatch.undo()
    again = wait_import(authed, upload(authed, "outage.jsonl", content).json()["import_job_id"])
    assert again["status"] == "completed" and again["error"] is None
    assert (again["accepted"], again["duplicates"]) == (500, 700)  # re-import fills the gap only
    assert _scalar(owner_engine, "SELECT count(*) FROM event") == 1200
    assert authed.get("/api/v1/system").json()["runtime"]["worker_status"] == "running"


def test_extreme_cardinality_import_completes_with_bounded_rule_state(
    authed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentinel_api.services import pipeline

    window_sizes: list[int] = []
    context_sizes: list[int] = []
    real_window, real_context = pipeline.load_rule_window, pipeline.build_context

    def spy_window(*args: Any, **kwargs: Any) -> Any:
        rows = real_window(*args, **kwargs)
        window_sizes.append(len(rows))
        return rows

    def spy_context(*args: Any, **kwargs: Any) -> Any:
        ctx = real_context(*args, **kwargs)
        context_sizes.append(len(ctx.existing_triggers) + len(ctx.prior_detections))
        return ctx

    monkeypatch.setattr(pipeline, "load_rule_window", spy_window)
    monkeypatch.setattr(pipeline, "build_context", spy_context)

    # RFC 5737 documentation ranges only: 3 x 254 usable addresses.
    ips = [
        str(ip)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        for ip in ipaddress.ip_network(net).hosts()
    ]
    n = 20_000
    records = [
        {
            "event_id": f"card-{i}",
            "event_time": recent(i % 1700),
            "kind": "auth.failure" if i % 2 else "process.start",
            "actor": f"user-{i:05d}",  # 20,000 distinct actors
            "asset": f"host-{i:05d}",  # 20,000 distinct assets
            "ip": ips[i % len(ips)],
            **({} if i % 2 else {"process": f"tool-{i % 997}.exe"}),
        }
        for i in range(n)
    ]
    started = time.monotonic()
    resp = upload(authed, "cardinality.jsonl", jsonl(records))
    assert resp.status_code == 202
    job = wait_import(authed, resp.json()["import_job_id"], timeout=90)
    elapsed = time.monotonic() - started

    assert job["status"] == "completed" and job["accepted"] == n and job["rejected"] == 0
    assert elapsed < 60, f"import of {n} high-cardinality events took {elapsed:.1f}s"
    batch_size = authed.app.state.runtime.settings.batch_size
    assert len(window_sizes) == n // batch_size
    # Each batch evaluates only its own entities' history, never the whole data set.
    assert max(window_sizes) <= batch_size <= pipeline.MAX_RULE_WINDOW_EVENTS
    assert max(context_sizes) == 0
    # No entity repeats, so nothing crosses a threshold; aggregate views stay bounded and fast.
    assert authed.get("/api/v1/detections").json()["total"] == 0
    t0 = time.monotonic()
    overview = authed.get("/api/v1/stats/overview", params={"range": "1h"})
    assert overview.status_code == 200 and overview.json()["totals"]["events"] == n
    page = authed.get("/api/v1/events", params={"limit": 200, "kind": "auth.failure"})
    assert page.status_code == 200 and len(page.json()["items"]) == 200 and page.json()["next_cursor"]
    assert time.monotonic() - t0 < 10


# --- BR-04: restart -----------------------------------------------------------------------------


def _seed_unfinished_work(engine: Any) -> dict[str, uuid.UUID]:
    """Rows a crashed process would leave behind: queued/running imports, running/paused replays."""
    ids = {k: uuid.uuid4() for k in ("source", "queued", "running", "replay_running", "replay_paused")}
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO source (id, kind, label, authorised, is_demo) VALUES (:s, 'file_import', 'x', true, false)"
            ),
            {"s": ids["source"]},
        )
        for key in ("queued", "running"):
            c.execute(
                text(
                    "INSERT INTO import_job (id, source_id, origin, filename, file_format, size_bytes, sha256, status,"
                    " rows_total, accepted, duplicates, rejected) VALUES (:j, :s, 'upload', :f, 'jsonl', 1, 'x', :st,"
                    " 0, 0, 0, 0)"
                ),
                {"j": ids[key], "s": ids["source"], "f": f"{key}.jsonl", "st": key},
            )
        for key, status in (("replay_running", "running"), ("replay_paused", "paused")):
            c.execute(
                text(
                    "INSERT INTO replay_run (id, source_id, scenario, seed, speed, status, events_total, "
                    "events_emitted) VALUES (:r, :s, 'baseline', 1, 1, :st, 10, 3)"
                ),
                {"r": ids[key], "s": ids["source"], "st": status},
            )
    return ids


def test_app_start_after_crash_marks_unfinished_work_interrupted_and_serves(app_engine: Any) -> None:
    from sentinel_api.config import get_settings
    from sentinel_api.main import create_app

    ids = _seed_unfinished_work(app_engine)
    uploads = get_settings().uploads_dir
    uploads.mkdir(parents=True, exist_ok=True)
    leftovers = [uploads / f"{ids[key]}.part" for key in ("queued", "running")]
    for path in leftovers:
        path.write_text('{"kind": "auth.failure"}\n', encoding="utf-8")
    unrelated = uploads / f"{uuid.uuid4()}.part"  # no job row: recovery must not guess at it
    unrelated.write_text("{}\n", encoding="utf-8")
    with TestClient(create_app(), base_url="http://testserver") as client:
        # The lifespan ran recovery before serving any request.
        for key in ("queued", "running"):
            assert _scalar(app_engine, "SELECT status FROM import_job WHERE id = :i", i=ids[key]) == "interrupted"
        # Their upload copies are never read again, so recovery deletes them.
        assert not any(path.exists() for path in leftovers)
        assert unrelated.exists()
        unrelated.unlink()
        for key in ("replay_running", "replay_paused"):
            assert _scalar(app_engine, "SELECT status FROM replay_run WHERE id = :i", i=ids[key]) == "interrupted"
        ready = client.get("/health/ready")
        assert ready.status_code == 200 and ready.json()["checks"]["worker"] == "running"

        login(client)
        history = {j["filename"]: j for j in client.get("/api/v1/sources/imports").json()}
        assert {history[f]["status"] for f in ("queued.jsonl", "running.jsonl")} == {"interrupted"}
        assert all("Re-importing is safe" in history[f]["error"] for f in ("queued.jsonl", "running.jsonl"))
        state = client.get("/api/v1/replay").json()
        assert state["current"] is None and {r["status"] for r in state["recent"]} == {"interrupted"}
        recovered = client.get("/api/v1/audit", params={"action": "runtime.recovered"}).json()["items"]
        assert len(recovered) == 1 and recovered[0]["details"] == {"imports": 2, "replays": 2}

        # The restarted runtime takes new work normally.
        resp = client.post("/api/v1/replay/start", json={"scenario": "process-burst", "seed": 7, "speed": 100})
        assert resp.status_code == 202
        assert wait_replay(client)["status"] == "completed"
        job = wait_import(client, upload(client, "after.jsonl", jsonl(_workload(50))).json()["import_job_id"])
        assert job["status"] == "completed" and job["accepted"] == 50


def test_restart_with_replay_and_import_in_flight_recovers_without_duplicates(app_engine: Any) -> None:
    from sentinel_api.main import create_app

    content = jsonl(_workload(6000))
    with TestClient(create_app(), base_url="http://testserver") as first:
        login(first)
        slow = {"scenario": "full-demo", "seed": 42, "speed": 0.1}  # would take ~5 minutes
        assert first.post("/api/v1/replay/start", json=slow).status_code == 202
        wait_for(lambda: (first.get("/api/v1/replay").json()["current"] or {}).get("events_emitted", 0) > 0, timeout=30)
        job_id = upload(first, "inflight.jsonl", content).json()["import_job_id"]
        # Stop as soon as the first batch is stored: the rest is still queued in memory.
        wait_for(
            lambda: first.get(f"/api/v1/sources/imports/{job_id}").json()["accepted"] > 0, timeout=30, interval=0.02
        )
    # Process stopped mid-work (lifespan shutdown).
    assert _scalar(app_engine, "SELECT status FROM import_job WHERE id = :i", i=job_id) == "interrupted"
    assert _scalar(app_engine, "SELECT status FROM replay_run") == "interrupted"
    partial = _scalar(app_engine, "SELECT count(*) FROM event")
    assert 0 < partial < 6000 + 401

    with TestClient(create_app(), base_url="http://testserver") as second:
        assert second.get("/health/ready").status_code == 200
        login(second)
        assert second.get(f"/api/v1/sources/imports/{job_id}").json()["status"] == "interrupted"
        # Redo both pieces of work: duplicates are ignored, so totals come out exact.
        again = wait_import(second, upload(second, "inflight.jsonl", content).json()["import_job_id"], timeout=60)
        assert again["status"] == "completed" and again["rows_total"] == 6000
        assert again["accepted"] + again["duplicates"] == 6000 and again["duplicates"] > 0
        resp = second.post("/api/v1/replay/start", json={"scenario": "full-demo", "seed": 42, "speed": 100})
        assert resp.status_code == 202
        run = wait_replay(second)
        assert run["status"] == "completed" and run["events_emitted"] == 401
        assert _scalar(app_engine, "SELECT count(*) FROM event") == 6000 + 401
        assert _scalar(app_engine, "SELECT count(*) - count(DISTINCT fingerprint) FROM event") == 0
        incidents = second.get("/api/v1/incidents", params={"origin": "demo"}).json()["items"]
        assert [i["risk_score"] for i in incidents] == [100, 70, 63]  # golden demo result, not doubled

"""Database integrity, least privilege, append-only audit and restart recovery."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from tests.conftest import TEST_DB


@pytest.fixture()
def app_engine(clean_db: None) -> Any:
    assert TEST_DB
    engine = create_engine(TEST_DB)
    yield engine
    engine.dispose()


def _seed_minimal(engine: Any) -> dict[str, str]:
    ids = {k: str(uuid.uuid4()) for k in ("source", "event", "incident", "action", "audit")}
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO source (id, kind, label, authorised, is_demo) VALUES (:s, 'synthetic', 't', true, true)"),
            {"s": ids["source"]},
        )
        c.execute(
            text(
                "INSERT INTO event (id, source_id, event_time, kind, data_json, raw_json, raw_hash, fingerprint, "
                "schema_version, is_demo) VALUES (:e, :s, now(), 'system.info', '{}', '{}', 'h', :fp, '1.0', true)"
            ),
            {"e": ids["event"], "s": ids["source"], "fp": uuid.uuid4().hex},
        )
        c.execute(
            text(
                "INSERT INTO incident (id, title, severity, status, risk_score, score_json, first_seen, last_seen, "
                "version, is_demo) VALUES (:i, 't', 'low', 'open', 1, '{}', now(), now(), 1, true)"
            ),
            {"i": ids["incident"]},
        )
        c.execute(
            text(
                "INSERT INTO incident_action (id, incident_id, actor, action, details_json) "
                "VALUES (:a, :i, 'system', 'created', '{}')"
            ),
            {"a": ids["action"], "i": ids["incident"]},
        )
        c.execute(
            text("INSERT INTO audit_log (id, actor, action, details_json) VALUES (:a, 'system', 'x', '{}')"),
            {"a": ids["audit"]},
        )
    return ids


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_log SET action = 'tampered'",
        "DELETE FROM audit_log",
        "UPDATE incident_action SET note = 'tampered'",
        "UPDATE event SET actor = 'tampered'",
    ],
)
def test_append_only_and_immutable_tables(app_engine: Any, statement: str) -> None:
    _seed_minimal(app_engine)
    with pytest.raises(DBAPIError), app_engine.begin() as c:
        c.execute(text(statement))


def test_owner_cannot_bypass_append_only_trigger(app_engine: Any, owner_engine: Any) -> None:
    _seed_minimal(app_engine)
    with pytest.raises(DBAPIError), owner_engine.begin() as c:
        c.execute(text("UPDATE audit_log SET action = 'tampered'"))


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE intruder (id int)",
        "DROP TABLE event",
        "TRUNCATE audit_log",
        "ALTER TABLE incident ADD COLUMN x int",
        "INSERT INTO alembic_version VALUES ('evil')",
    ],
)
def test_runtime_role_has_least_privilege(app_engine: Any, statement: str) -> None:
    with app_engine.connect() as c:
        role = c.execute(text("SELECT current_user")).scalar()
    if role != "sentinel_app":
        pytest.skip("TEST_DATABASE_URL does not use the least-privilege sentinel_app role")
    with pytest.raises((ProgrammingError, DBAPIError)), app_engine.begin() as c:
        c.execute(text(statement))


def test_unique_fingerprint_and_foreign_keys_enforced(app_engine: Any) -> None:
    ids = _seed_minimal(app_engine)
    with pytest.raises(DBAPIError), app_engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO event (id, source_id, event_time, kind, data_json, raw_json, raw_hash, fingerprint,"
                " schema_version, is_demo) SELECT gen_random_uuid(), source_id, now(), kind, '{}', '{}', 'h', "
                "fingerprint, '1.0', true FROM event WHERE id = :e"
            ),
            {"e": ids["event"]},
        )
    with pytest.raises(DBAPIError), app_engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO incident_action (id, incident_id, actor, action, details_json) "
                "VALUES (gen_random_uuid(), gen_random_uuid(), 'x', 'y', '{}')"
            )
        )
    with pytest.raises(DBAPIError), app_engine.begin() as c:
        c.execute(text("UPDATE incident SET status = 'deleted'"))


def test_restart_marks_unfinished_work_interrupted(app_engine: Any) -> None:
    from sentinel_api.config import get_settings
    from sentinel_api.services.runtime import Runtime

    ids = _seed_minimal(app_engine)
    job_id, run_id = uuid.uuid4(), uuid.uuid4()
    with app_engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO import_job (id, source_id, origin, filename, file_format, size_bytes, sha256, status,"
                " rows_total, accepted, duplicates, rejected) VALUES (:j, :s, 'upload', 'f.jsonl', 'jsonl', 1, "
                "'x', 'running', 0, 0, 0, 0)"
            ),
            {"j": job_id, "s": ids["source"]},
        )
        c.execute(
            text(
                "INSERT INTO replay_run (id, source_id, scenario, seed, speed, status, events_total, "
                "events_emitted) VALUES (:r, :s, 'baseline', 1, 1, 'running', 10, 3)"
            ),
            {"r": run_id, "s": ids["source"]},
        )
    Runtime(get_settings()).recover_interrupted()
    with app_engine.connect() as c:
        assert c.execute(text("SELECT status FROM import_job WHERE id = :j"), {"j": job_id}).scalar() == "interrupted"
        assert c.execute(text("SELECT status FROM replay_run WHERE id = :r"), {"r": run_id}).scalar() == "interrupted"
        assert c.execute(text("SELECT count(*) FROM audit_log WHERE action = 'runtime.recovered'")).scalar() == 1


def test_retention_keeps_evidence_and_purges_old_events(app_engine: Any) -> None:
    from sentinel_api.config import get_settings
    from sentinel_api.services.runtime import Runtime

    ids = _seed_minimal(app_engine)
    # Insert an old event directly (received_at in the past) - immutable rows can still be inserted.
    with app_engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO event (id, source_id, event_time, received_at, kind, data_json, raw_json, raw_hash,"
                " fingerprint, schema_version, is_demo) VALUES (gen_random_uuid(), :s, now() - interval '60 days',"
                " now() - interval '60 days', 'system.info', '{}', '{}', 'h', 'old-fp', '1.0', true)"
            ),
            {"s": ids["source"]},
        )
    result = Runtime(get_settings()).run_maintenance()
    assert result["events"] == 1
    with app_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM event")).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM audit_log WHERE action = 'retention.purged'")).scalar() == 1

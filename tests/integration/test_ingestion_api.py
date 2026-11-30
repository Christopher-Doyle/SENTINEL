"""ST-F01/F03/N03: imports, validation, quarantine, deduplication and limits."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tests.conftest import FIXTURES, wait_import


def upload(client: Any, name: str, content: bytes, consent: str = "true") -> Any:
    return client.post(
        "/api/v1/sources/import", files={"file": (name, content, "application/octet-stream")}, data={"consent": consent}
    )


def jsonl(records: list[dict[str, Any]]) -> bytes:
    return ("\n".join(json.dumps(r) for r in records) + "\n").encode()


def recent(seconds: int = 0) -> str:
    return (datetime.now(UTC) - timedelta(minutes=30) + timedelta(seconds=seconds)).isoformat()


def test_import_jsonl_with_malformed_rows_reports_without_crashing(authed: Any) -> None:
    content = (FIXTURES / "imports" / "sample-auth.jsonl").read_bytes()
    resp = upload(authed, "sample-auth.jsonl", content)
    assert resp.status_code == 202
    job = wait_import(authed, resp.json()["import_job_id"])
    assert job["status"] == "completed"
    assert job["rejected"] == 5
    assert job["accepted"] == job["rows_total"] - 5
    reasons = " ".join(r["reason"] for r in job["rejects"])
    assert "timezone" in reasons and "invalid JSON" in reasons and "must be one of" in reasons
    assert all(r["line_no"] > 0 for r in job["rejects"])
    # Brute force + suspicious success detected on imported data; impossible travel stays demo-only.
    rules = {d["rule_id"] for d in authed.get("/api/v1/detections").json()["items"]}
    assert rules == {"ST-R001", "ST-R002"}


def test_reimport_is_deduplicated(authed: Any) -> None:
    content = (FIXTURES / "imports" / "sample-auth.jsonl").read_bytes()
    first = wait_import(authed, upload(authed, "a.jsonl", content).json()["import_job_id"])
    second = wait_import(authed, upload(authed, "b.jsonl", content).json()["import_job_id"])
    assert second["accepted"] == 0
    assert second["duplicates"] == first["accepted"]
    total = authed.get("/api/v1/stats/overview").json()["totals"]["events"]
    assert total == first["accepted"]


def test_csv_import_and_column_mismatch(authed: Any) -> None:
    content = (FIXTURES / "imports" / "sample-host-activity.csv").read_bytes()
    job = wait_import(authed, upload(authed, "hosts.csv", content).json()["import_job_id"])
    assert job["status"] == "completed" and job["accepted"] > 300
    assert job["rejected"] == 1 and "columns" in job["rejects"][0]["reason"]
    assert any(d["rule_id"] == "ST-R004" for d in authed.get("/api/v1/detections").json()["items"])


def test_ten_thousand_event_import_preserves_counts(authed: Any) -> None:
    records = [
        {
            "event_id": f"bulk-{i}",
            "event_time": recent(i % 1700),
            "kind": "system.info",
            "asset": f"srv-{i % 50}",
            "data": {"seq": i},
        }
        for i in range(10_000)
    ]
    records.insert(5000, {"event_time": "bad", "kind": "system.info"})
    records.insert(6000, dict(records[10]))  # duplicate of an earlier row
    job = wait_import(authed, upload(authed, "bulk.jsonl", jsonl(records)).json()["import_job_id"], timeout=120)
    assert job["rows_total"] == 10_002
    assert job["accepted"] == 10_000
    assert job["duplicates"] == 1
    assert job["rejected"] == 1


def test_hostile_content_is_stored_as_inert_text_and_secrets_redacted(authed: Any) -> None:
    content = (FIXTURES / "imports" / "hostile-content.jsonl").read_bytes()
    job = wait_import(authed, upload(authed, "hostile.jsonl", content).json()["import_job_id"])
    assert job["rejected"] == 2  # prototype key and oversized value
    events = authed.get("/api/v1/events", params={"limit": 50}).json()["items"]
    actors = {e["actor"] for e in events}
    assert "<script>alert('actor')</script>" in actors  # stored verbatim, rendered as text by the UI
    assert "admin" in actors  # full-width form folded by NFKC
    blob = json.dumps(events)
    assert "Sup3rS3cret" not in blob and "deadbeef" not in blob and "abcdefghijklmnopqrstuvwxyz" not in blob
    detail = authed.get(f"/api/v1/events/{events[0]['id']}").json()
    assert "Sup3rS3cret" not in json.dumps(detail["raw"])


def test_import_requires_explicit_consent(authed: Any) -> None:
    resp = upload(authed, "x.jsonl", b'{"kind":"system.info"}\n', consent="false")
    assert resp.status_code == 422
    assert resp.json()["error"]["fields"][0]["field"] == "consent"


def test_unsupported_extension_and_content_rejected(authed: Any) -> None:
    assert upload(authed, "evil.exe", b"MZ\x90\x00").status_code == 422
    assert upload(authed, "evil.jsonl", b"MZ\x90\x00binary").status_code == 422
    assert upload(authed, "doc.jsonl", b"PK\x03\x04zip").status_code == 422
    assert (
        upload(
            authed, "x.jsonl", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        ).status_code
        == 422
    )
    assert upload(authed, "x.csv", b"just,some,columns\n1,2,3\n").status_code == 422
    assert upload(authed, "empty.jsonl", b"").status_code == 422
    assert upload(authed, "bad-utf8.jsonl", b'{"a": "\xff\xfe\xfa"}' + b" " * 10).status_code == 422


def test_oversized_upload_rejected(authed: Any) -> None:
    big = b'{"kind":"system.info"}\n' + b"x" * (26 * 1024 * 1024)
    resp = upload(authed, "big.jsonl", big)
    assert resp.status_code == 413


def test_local_import_path_traversal_denied(authed: Any, data_dir: Path) -> None:
    for name in ("../secrets.jsonl", "..\\..\\windows\\win.ini", "/etc/passwd", "sub/dir.jsonl", "..", "%2e%2e"):
        resp = authed.post("/api/v1/sources/import-local", json={"filename": name, "consent": True})
        assert resp.status_code in (403, 404), name
    outside = data_dir / "outside.jsonl"
    outside.write_text('{"kind":"system.info"}\n')
    resp = authed.post("/api/v1/sources/import-local", json={"filename": "../outside.jsonl", "consent": True})
    assert resp.status_code == 403


def test_local_import_from_permitted_directory(authed: Any, data_dir: Path) -> None:
    shutil.copy(FIXTURES / "imports" / "sample-host-activity.csv", data_dir / "imports" / "hosts.csv")
    files = authed.get("/api/v1/sources/local-files").json()
    assert [f["filename"] for f in files] == ["hosts.csv"]
    resp = authed.post("/api/v1/sources/import-local", json={"filename": "hosts.csv", "consent": True})
    assert resp.status_code == 202
    job = wait_import(authed, resp.json()["import_job_id"])
    assert job["origin"] == "local" and job["accepted"] > 0
    assert (
        authed.post("/api/v1/sources/import-local", json={"filename": "hosts.csv", "consent": False}).status_code == 400
    )


def test_import_history_and_audit(authed: Any) -> None:
    upload(authed, "one.jsonl", jsonl([{"event_time": recent(), "kind": "system.info", "asset": "a"}]))
    history = authed.get("/api/v1/sources/imports").json()
    assert history and history[0]["filename"] == "one.jsonl"
    actions = [a["action"] for a in authed.get("/api/v1/audit").json()["items"]]
    assert "import.queued" in actions
    sources = authed.get("/api/v1/sources").json()
    assert sources[0]["kind"] == "file_import" and sources[0]["is_demo"] is False


def test_events_cursor_pagination_and_filters(authed: Any) -> None:
    records = [
        {
            "event_time": recent(i),
            "kind": "auth.failure" if i % 2 else "system.info",
            "actor": f"user{i % 3}",
            "asset": "host-1",
            "ip": "192.0.2.1",
            "data": {"i": i},
        }
        for i in range(25)
    ]
    wait_import(authed, upload(authed, "p.jsonl", jsonl(records)).json()["import_job_id"])
    seen, cursor = [], None
    while True:
        page = authed.get("/api/v1/events", params={"limit": 10, **({"cursor": cursor} if cursor else {})}).json()
        seen += [e["id"] for e in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == 25
    failures = authed.get("/api/v1/events", params={"kind": "auth.failure", "actor": "USER1"}).json()["items"]
    assert failures and all(e["kind"] == "auth.failure" and e["actor"] == "user1" for e in failures)
    assert authed.get("/api/v1/events", params={"cursor": "garbage!!"}).status_code == 400
    assert authed.get("/api/v1/events", params={"kind": "nope"}).status_code == 400
    assert authed.get("/api/v1/events", params={"since": "2026-01-01T00:00:00"}).status_code == 400
    assert authed.get("/api/v1/events", params={"limit": 1000}).status_code == 400
    q = authed.get("/api/v1/events", params={"q": "user2%' OR '1'='1"}).json()["items"]
    assert q == []  # parameterised: injection text is just a literal search string

"""Regression tests for security controls listed in docs/security-coverage-matrix.md.

Each test names the attack class it covers. They exercise the real parsing and
redaction code paths with hostile input; none of them touches a network or host.
"""

from __future__ import annotations

import io
import time
from typing import Any

import pytest

from sentinel_api.config import Settings
from sentinel_api.observability import redact
from sentinel_api.security import AccessToken
from sentinel_api.services.ingestion import iter_csv, iter_jsonl, sanitise_filename
from sentinel_api.services.reports import md
from sentinel_detector.normalise import redact_string


def _settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1/db", **kwargs)  # type: ignore[call-arg, arg-type]


def _jsonl(data: bytes, max_line: int = 1024, max_rows: int = 100) -> list[Any]:
    return list(iter_jsonl(io.BytesIO(data), max_line, max_rows))


# --- #7 ReDoS: worst-case inputs at the maximum accepted size stay linear -------------
WORST_CASES = [
    "password=" * 7000,
    "a" * 60_000 + "!",
    "Bearer " + "A" * 60_000,
    ("token: " + " " * 3) * 5000,
    "https://" * 7000,
    "_" * 60_000,
    "1." * 30_000,
]


@pytest.mark.parametrize("payload", WORST_CASES, ids=range(len(WORST_CASES)))
@pytest.mark.parametrize("fn", [redact_string, redact, md], ids=["normalise.redact_string", "logs.redact", "report.md"])
def test_redos_worst_cases_finish_quickly(fn: Any, payload: str) -> None:
    started = time.perf_counter()
    fn(payload)
    assert time.perf_counter() - started < 0.5


# --- #13 Insecure deserialisation: strict JSON only ------------------------------------
@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b'{"kind":"auth.failure","kind":"auth.success"}\n', "duplicate key"),
        (b'{"kind":"auth.failure","n":NaN}\n', "non-standard JSON constant"),
        (b'{"kind":"auth.failure","n":Infinity}\n', "non-standard JSON constant"),
        (b"[1,2,3]\n", "must be a JSON object"),
        (b"\xff\xfe{}\n", "not valid UTF-8"),
        (b"[" * 100_000 + b"\n", "invalid JSON"),
    ],
    ids=["duplicate-key", "nan", "infinity", "array", "bad-utf8", "deep-nesting"],
)
def test_jsonl_rejects_ambiguous_or_non_standard_rows(line: bytes, reason: str) -> None:
    items = _jsonl(line, max_line=200_000)
    assert len(items) == 1 and items[0].record is None
    assert items[0].parse_error is not None
    assert reason in items[0].parse_error[1] or (reason == "invalid JSON" and "nesting" in items[0].parse_error[1])


# --- Resource exhaustion: per-line and per-file row limits -----------------------------
def test_oversized_line_is_rejected_and_parsing_resumes() -> None:
    data = b'{"pad":"' + b"x" * 5000 + b'"}\n{"kind":"auth.failure"}\n'
    items = _jsonl(data, max_line=1024)
    assert items[0].parse_error == ("line", "line exceeds 1024 bytes")
    assert items[1].record == {"kind": "auth.failure"}


def test_row_limit_stops_the_import() -> None:
    items = _jsonl(b'{"kind":"auth.failure"}\n' * 10, max_rows=3)
    assert [i.record is not None for i in items] == [True, True, True, False]
    assert items[-1].parse_error is not None and "row limit of 3" in items[-1].parse_error[1]


def test_csv_row_limit_stops_the_import() -> None:
    data = b"event_time,kind\n" + b"2026-11-28T08:00:00Z,auth.failure\n" * 10
    items = list(iter_csv(io.BytesIO(data), 1024, 2))
    assert sum(i.record is not None for i in items) == 2
    assert items[-1].parse_error is not None and "row limit" in items[-1].parse_error[1]


# --- #15 Path traversal / malicious uploads: hostile filenames are flattened -----------
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\win.ini", "win.ini"),
        ("C:\\temp\\evil.jsonl", "evil.jsonl"),
        ("report\x00.csv", "report.csv"),
        ("ｅｖｉｌ．ｊｓｏｎｌ", "evil.jsonl"),  # full-width forms fold under NFKC
        ("...", "upload"),
        ("", "upload"),
    ],
)
def test_upload_filenames_cannot_escape_or_smuggle(name: str, expected: str) -> None:
    out = sanitise_filename(name)
    assert out == expected
    assert "/" not in out and "\\" not in out and ".." not in out


def test_upload_filename_length_is_capped() -> None:
    assert len(sanitise_filename("a" * 1000 + ".csv")) <= 200


# --- Broken access control: no anonymous access off loopback ---------------------------
def test_refuses_non_loopback_bind_without_a_token() -> None:
    with pytest.raises(RuntimeError, match="non-loopback"):
        AccessToken(_settings(app_host="0.0.0.0", sentinel_access_token=None))  # noqa: S104 - asserting the refusal


def test_loopback_without_token_generates_a_one_time_token() -> None:
    token = AccessToken(_settings(app_host="127.0.0.1", sentinel_access_token=None))
    assert token.generated
    revealed = token.reveal_generated()
    assert revealed and token.verify(revealed)
    assert token.reveal_generated() is None  # shown once only


# --- #11 Spoofed IP headers: the server never trusts X-Forwarded-* ---------------------
def test_server_runs_without_proxy_header_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    from sentinel_api import main

    captured: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: captured.update(kw))
    monkeypatch.setattr(main, "get_settings", lambda: _settings(sentinel_access_token="t" * 40))
    main.run()
    assert captured["proxy_headers"] is False


# --- #15 Path traversal: the SPA fallback never serves files outside the build ---------
@pytest.mark.parametrize(
    "path",
    [
        "/%2e%2e/secret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e%2fsecret.txt",
        "/assets/..%2f..%2fsecret.txt",
        "/sub/../../secret.txt",
    ],
)
def test_spa_fallback_does_not_escape_the_build_directory(tmp_path: Any, path: str) -> None:
    from fastapi.testclient import TestClient

    from sentinel_api.main import create_app

    (tmp_path / "secret.txt").write_text("TOP-SECRET", encoding="utf-8")
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>shell</title>", encoding="utf-8")
    (dist / "favicon.svg").write_text("<svg/>", encoding="utf-8")
    client = TestClient(create_app(_settings(sentinel_access_token="t" * 40), static_dir=dist, start_runtime=False))
    resp = client.get(path)
    assert "TOP-SECRET" not in resp.text
    assert resp.status_code in (400, 404) or "<title>shell</title>" in resp.text
    assert client.get("/favicon.svg").text == "<svg/>"

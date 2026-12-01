"""ST-N01.6: the default demo and the ingestion pipeline make no outbound network connections.

A process-wide audit hook (PEP 578) refuses every socket connect, send-to and name lookup whose
destination is not loopback while the guard is active. Audit events fire inside CPython's socket
module itself, so this also covers worker threads and libraries that bypass ``socket.socket``
methods. (PostgreSQL traffic goes through libpq's own C sockets to 127.0.0.1; it is loopback
anyway.) The hook stays installed for the session but is inert unless a test switches it on.
"""

from __future__ import annotations

import ipaddress
import socket
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from tests.conftest import FIXTURES, login, wait_import, wait_replay

_STATE: dict[str, Any] = {"active": False, "installed": False, "blocked": []}
_ADDRESS_EVENTS = {"socket.connect", "socket.sendto", "socket.sendmsg"}
_LOOKUP_EVENTS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr"}


def _is_loopback(host: Any) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    host = str(host).strip("[]").split("%", 1)[0]
    if host.lower() in ("localhost", "localhost.", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # any other host name would need a DNS lookup


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if not _STATE["active"]:
        return
    target: Any = None
    if event in _ADDRESS_EVENTS and len(args) >= 2:
        address = args[1]
        if not isinstance(address, tuple) or not address:
            return  # AF_UNIX path: local by definition
        target = address[0]
    elif event in _LOOKUP_EVENTS and args:
        target = args[0]
    else:
        return
    if not _is_loopback(target):
        _STATE["blocked"].append((event, str(target)))
        raise PermissionError(f"network egress blocked by test guard: {event} {target}")


@contextmanager
def no_egress() -> Iterator[list[tuple[str, str]]]:
    if not _STATE["installed"]:
        sys.addaudithook(_audit)
        _STATE["installed"] = True
    blocked: list[tuple[str, str]] = []
    _STATE["blocked"] = blocked
    _STATE["active"] = True
    try:
        yield blocked
    finally:
        _STATE["active"] = False


def test_guard_blocks_outbound_and_allows_loopback() -> None:
    with no_egress() as blocked:
        # 192.0.2.1 is TEST-NET-1 (RFC 5737); the guard refuses before any packet is sent.
        with pytest.raises(PermissionError), socket.socket() as raw:
            raw.settimeout(0.5)
            raw.connect(("192.0.2.1", 80))
        with pytest.raises(PermissionError), socket.create_connection(("192.0.2.1", 80), timeout=0.5):
            pass  # refused at address resolution, before connect
        with pytest.raises(PermissionError):
            socket.getaddrinfo("example.invalid", 443)
        with pytest.raises(PermissionError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(b"x", ("198.51.100.7", 53))
        # Loopback stays usable (asyncio's self-pipe and the local database need it).
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            with socket.create_connection(server.getsockname(), timeout=2):
                pass
    assert [event for event, _ in blocked] == [
        "socket.connect",
        "socket.getaddrinfo",
        "socket.getaddrinfo",
        "socket.sendto",
    ]


def test_demo_replay_and_import_pipeline_make_no_outbound_connections(clean_db: None) -> None:
    from fastapi.testclient import TestClient

    from sentinel_api.main import create_app

    with no_egress() as blocked:
        app = create_app()
        with TestClient(app, base_url="http://testserver") as client:
            login(client)
            resp = client.post("/api/v1/replay/start", json={"scenario": "full-demo", "seed": 42, "speed": 100})
            assert resp.status_code == 202, resp.text
            run = wait_replay(client)
            assert run["status"] == "completed" and run["events_emitted"] == 401

            content = (FIXTURES / "imports" / "sample-auth.jsonl").read_bytes()
            resp = client.post(
                "/api/v1/sources/import",
                files={"file": ("sample-auth.jsonl", content, "application/octet-stream")},
                data={"consent": "true"},
            )
            assert resp.status_code == 202, resp.text
            job = wait_import(client, resp.json()["import_job_id"])
            assert job["status"] == "completed" and job["accepted"] > 0

            # Detection, correlation, reporting and the dashboard reads all ran under the guard.
            incidents = client.get("/api/v1/incidents").json()["items"]
            assert len(incidents) >= 3
            report = client.get(f"/api/v1/incidents/{incidents[0]['id']}/report", params={"format": "md"})
            assert report.status_code == 200
            assert client.get("/api/v1/stats/overview").status_code == 200
            assert client.get("/health/ready").status_code == 200
            runtime = client.get("/api/v1/system").json()["runtime"]
            assert runtime["failures"] == 0 and runtime["worker_restarts"] == 0
    assert blocked == []  # nothing even attempted a non-loopback connection or lookup

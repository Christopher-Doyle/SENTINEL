"""Authentication, CSRF, rate limiting, HTTP hardening and canonical errors."""

from __future__ import annotations

from typing import Any

import pytest

from tests.conftest import TEST_DB, TEST_OWNER_DB, TEST_TOKEN, login

PROTECTED = [
    ("GET", "/api/v1/events"),
    ("GET", "/api/v1/incidents"),
    ("GET", "/api/v1/rules"),
    ("GET", "/api/v1/stats/overview"),
    ("GET", "/api/v1/audit"),
    ("GET", "/api/v1/stream"),
    ("GET", "/api/v1/replay"),
    ("POST", "/api/v1/replay/start"),
    ("POST", "/api/v1/data/purge"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_endpoints_require_a_session(app_client: Any, method: str, path: str) -> None:
    resp = app_client.request(method, path, json={})
    assert resp.status_code == 401
    body = resp.json()["error"]
    assert body["status"] == 401 and body["correlation_id"]


def test_health_is_public_and_versioned(app_client: Any) -> None:
    assert app_client.get("/health").json()["status"] == "ok"
    ready = app_client.get("/health/ready")
    assert ready.status_code == 200 and ready.json()["checks"]["database"] == "ok"


def _secret_values() -> list[str]:
    from sqlalchemy.engine import make_url

    secrets = [TEST_TOKEN]
    for url in (TEST_DB, TEST_OWNER_DB):
        if url:
            parsed = make_url(url)
            secrets += [url, parsed.render_as_string(hide_password=False)]
            if parsed.password:
                secrets.append(str(parsed.password))
    return secrets


def _assert_no_secrets(*payloads: str) -> None:
    secrets = _secret_values()
    for text in payloads:
        lowered = text.lower()
        assert not any(s in text for s in secrets), "a secret value leaked into a health/system payload"
        assert "postgresql" not in lowered and "password" not in lowered and "database_url" not in lowered


def test_health_separates_liveness_from_readiness_and_exposes_status_without_secrets(
    app_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SG-05: liveness vs readiness, version, build SHA, worker status, queue depth; no secrets."""
    from sqlalchemy.exc import OperationalError

    from sentinel_api.config import VERSION
    from sentinel_api.routers import system

    runtime = app_client.app.state.runtime
    monkeypatch.setattr(runtime.settings, "build_sha", "abc1234")
    monkeypatch.setattr(runtime, "pending_events", 1234)

    live = app_client.get("/health")
    assert live.status_code == 200
    assert live.json() == {"status": "ok", "version": VERSION, "build_sha": "abc1234"}
    ready = app_client.get("/health/ready")
    body = ready.json()
    assert ready.status_code == 200 and body["status"] == "ready"
    assert body["version"] == VERSION and body["build_sha"] == "abc1234"
    assert body["checks"] == {"database": "ok", "worker": "running"}
    assert body["queue_depth_events"] == 1234
    assert isinstance(body["uptime_seconds"], int) and body["uptime_seconds"] >= 0
    assert set(body) == {"status", "version", "build_sha", "checks", "queue_depth_events", "uptime_seconds"}
    payloads = [live.text, ready.text]

    def database_down() -> Any:
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    # Database unavailable: readiness fails with 503; liveness never touches the database.
    with monkeypatch.context() as m:
        m.setattr(system, "session_scope", database_down)
        down = app_client.get("/health/ready")
        assert down.status_code == 503
        assert down.json()["status"] == "degraded"
        assert down.json()["checks"] == {"database": "unavailable", "worker": "running"}
        still_live = app_client.get("/health")
        assert still_live.status_code == 200 and still_live.json()["status"] == "ok"
        payloads += [down.text, still_live.text]

    # Worker degraded (e.g. retrying a lost database connection): not ready, still live.
    with monkeypatch.context() as m:
        m.setattr(runtime.stats, "status", "degraded")
        degraded = app_client.get("/health/ready")
        assert degraded.status_code == 503 and degraded.json()["checks"] == {"database": "ok", "worker": "degraded"}
        assert app_client.get("/health").status_code == 200
        payloads.append(degraded.text)

    assert app_client.get("/health/ready").status_code == 200  # recovers once both checks pass

    # The authenticated system view adds runtime detail (worker, queue, limits) - still no secrets.
    login(app_client)
    system_view = app_client.get("/api/v1/system")
    info = system_view.json()
    assert info["version"] == VERSION and info["build_sha"] == "abc1234"
    assert info["runtime"]["worker_status"] == "running" and info["runtime"]["queue_depth_events"] == 1234
    assert info["runtime"]["queue_capacity_events"] == runtime.settings.max_queue_events
    payloads.append(system_view.text)
    _assert_no_secrets(*payloads)


def test_login_sets_hardened_cookies_and_audits(app_client: Any) -> None:
    resp = app_client.post("/api/v1/session", json={"token": TEST_TOKEN})
    assert resp.status_code == 200
    cookies = resp.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("sentinel_session="))
    assert "HttpOnly" in session_cookie and "SameSite=strict" in session_cookie.replace("Strict", "strict")
    csrf_cookie = next(c for c in cookies if c.startswith("sentinel_csrf="))
    assert "HttpOnly" not in csrf_cookie
    app_client.headers["X-CSRF-Token"] = resp.json()["csrf_token"]
    actions = [a["action"] for a in app_client.get("/api/v1/audit").json()["items"]]
    assert "session.login" in actions


def test_wrong_token_is_rejected_and_audited(app_client: Any) -> None:
    resp = app_client.post("/api/v1/session", json={"token": "wrong-token-value"})
    assert resp.status_code == 401
    login(app_client)
    actions = [a["action"] for a in app_client.get("/api/v1/audit").json()["items"]]
    assert "session.login_failed" in actions


def test_login_rate_limit_ignores_spoofed_forwarding_headers(app_client: Any) -> None:
    for i in range(5):
        r = app_client.post("/api/v1/session", json={"token": "nope"}, headers={"X-Forwarded-For": f"10.0.0.{i}"})
        assert r.status_code == 401
    r = app_client.post("/api/v1/session", json={"token": TEST_TOKEN}, headers={"X-Forwarded-For": "10.9.9.9"})
    assert r.status_code == 429 and "retry-after" in {k.lower() for k in r.headers}


def test_mutations_require_csrf_token(authed: Any) -> None:
    token = authed.headers.pop("X-CSRF-Token")
    assert authed.post("/api/v1/replay/stop").status_code == 403
    assert authed.post("/api/v1/replay/stop", headers={"X-CSRF-Token": "forged"}).status_code == 403
    authed.headers["X-CSRF-Token"] = token
    assert authed.post("/api/v1/replay/stop").status_code == 409  # passes CSRF; nothing running


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example",
        "http://testserver:9999",  # same host, other local service on another port
        "https://testserver",  # scheme differs
        "null",
    ],
)
def test_cross_origin_mutation_rejected(authed: Any, origin: str) -> None:
    resp = authed.post("/api/v1/replay/stop", headers={"Origin": origin})
    assert resp.status_code == 403


def test_same_origin_mutation_accepted(authed: Any) -> None:
    resp = authed.post("/api/v1/replay/stop", headers={"Origin": "http://testserver"})
    assert resp.status_code == 409  # passed the origin and CSRF checks; nothing running


def test_logout_revokes_session(authed: Any) -> None:
    assert authed.delete("/api/v1/session").status_code == 204
    authed.cookies.clear()
    assert authed.get("/api/v1/incidents").status_code == 401


def test_untrusted_host_header_rejected(app_client: Any) -> None:
    resp = app_client.get("/health", headers={"Host": "attacker.example"})
    assert resp.status_code == 400


def test_security_headers_present(authed: Any) -> None:
    resp = authed.get("/api/v1/incidents")
    h = resp.headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert "script-src 'self'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"
    assert h["referrer-policy"] == "no-referrer"
    assert h["x-correlation-id"]
    assert "server" not in {k.lower() for k in h} or "uvicorn" not in h.get("server", "")


def test_oversized_json_body_rejected_with_413(authed: Any) -> None:
    resp = authed.patch(
        "/api/v1/incidents/00000000-0000-0000-0000-000000000000",
        content=b'{"version": 1, "note": "' + b"x" * 70_000 + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 413


def test_malformed_request_returns_field_errors(authed: Any) -> None:
    resp = authed.post("/api/v1/replay/start", json={"scenario": "nope", "speed": 1000})
    assert resp.status_code == 400
    fields = {f["field"] for f in resp.json()["error"]["fields"]}
    assert {"scenario", "speed"} <= fields
    assert "nope" not in resp.text  # hostile input is not echoed back


def test_unknown_api_route_is_json_404(authed: Any) -> None:
    resp = authed.get("/api/v1/does-not-exist")
    assert resp.status_code == 404 and resp.json()["error"]["message"]


def test_correlation_id_honours_safe_request_id_only(app_client: Any) -> None:
    good = app_client.get("/health", headers={"X-Request-ID": "abcdef12-3456"})
    assert good.headers["x-correlation-id"] == "abcdef12-3456"
    bad = app_client.get("/health", headers={"X-Request-ID": "<script>"})
    assert bad.headers["x-correlation-id"] != "<script>"


def test_openapi_schema_served_and_docs_ui_disabled(app_client: Any) -> None:
    schema = app_client.get("/api/openapi.json").json()
    assert "/api/v1/incidents/{incident_id}" in schema["paths"]
    assert app_client.get("/docs").status_code in (401, 404) or "swagger" not in app_client.get("/docs").text.lower()

"""Shared pytest fixtures.

Database tests run against a disposable PostgreSQL database named by
``TEST_DATABASE_URL`` (runtime role) and ``TEST_MIGRATION_DATABASE_URL``
(schema owner, used for migrations and cleanup). They are skipped when those
variables are absent so the pure unit tests always run.
"""

from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
TEST_TOKEN = "test-owner-token-0123456789-abcdefghijkl"


# Only the disposable test-database URLs come from the developer's .env. Anything else there
# (LOCAL_IMPORTS_DIR, DEMO_MODE, limits...) would make results depend on the local machine.
_DOTENV_KEYS = frozenset({"TEST_DATABASE_URL", "TEST_MIGRATION_DATABASE_URL"})


def _load_dotenv() -> None:
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            if key.strip() in _DOTENV_KEYS:
                os.environ.setdefault(key.strip(), value.strip())


_load_dotenv()
TEST_DB = os.environ.get("TEST_DATABASE_URL")
TEST_OWNER_DB = os.environ.get("TEST_MIGRATION_DATABASE_URL")
_DATA_DIR = Path(tempfile.mkdtemp(prefix="sentinel-test-"))

# Configure the application *before* any sentinel_api module reads settings.
os.environ.update(
    {
        "APP_ENV": "test",
        "APP_HOST": "127.0.0.1",
        "SENTINEL_ACCESS_TOKEN": TEST_TOKEN,
        "ALLOWED_HOSTS": "testserver,127.0.0.1,localhost",
        "DATA_DIR": str(_DATA_DIR),
        "LOG_LEVEL": "WARNING",
        "MAX_UPLOAD_MB": "25",
    }
)
if TEST_DB:
    os.environ["DATABASE_URL"] = TEST_DB
if TEST_OWNER_DB:
    os.environ["MIGRATION_DATABASE_URL"] = TEST_OWNER_DB

# The app's Settings also read ./.env directly. Disable that so tests see only the
# environment configured above, whatever the developer's .env contains.
from sentinel_api.config import Settings  # noqa: E402

Settings.model_config["env_file"] = None

TABLES = (
    "stream_event, analyst_session, audit_log, incident_action, incident_detection, incident, "
    "detection_event, detection, rule_revision, rule, import_reject, import_job, replay_run, event, source"
)


@pytest.fixture(scope="session")
def migrated_db() -> Iterator[str]:
    if not TEST_DB or not TEST_OWNER_DB:
        pytest.skip("TEST_DATABASE_URL / TEST_MIGRATION_DATABASE_URL not configured")
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ROOT / "services" / "api" / "alembic.ini"))
    cfg.attributes["database_url"] = TEST_OWNER_DB
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield TEST_OWNER_DB


@pytest.fixture()
def clean_db(migrated_db: str) -> Iterator[None]:
    from sqlalchemy import create_engine, text

    engine = create_engine(migrated_db)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE"))
    engine.dispose()
    imports = _DATA_DIR / "imports"
    imports.mkdir(parents=True, exist_ok=True)
    for f in imports.iterdir():
        if f.is_file():
            f.unlink()
    from sentinel_api.security import import_limiter, login_limiter, mutation_limiter

    for limiter in (login_limiter, mutation_limiter, import_limiter):
        limiter.reset()
    yield


@pytest.fixture()
def owner_engine(migrated_db: str) -> Iterator[Any]:
    from sqlalchemy import create_engine

    engine = create_engine(migrated_db)
    yield engine
    engine.dispose()


@pytest.fixture()
def app_client(clean_db: None) -> Iterator[Any]:
    from fastapi.testclient import TestClient

    from sentinel_api.main import create_app

    app = create_app()
    with TestClient(app, base_url="http://testserver") as client:
        yield client


@pytest.fixture()
def authed(app_client: Any) -> Any:
    login(app_client)
    return app_client


def login(client: Any, token: str = TEST_TOKEN) -> dict[str, str]:
    resp = client.post("/api/v1/session", json={"token": token})
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    client.headers.update({"X-CSRF-Token": csrf})
    return {"X-CSRF-Token": csrf}


def wait_for(predicate: Callable[[], Any], timeout: float = 30.0, interval: float = 0.1) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"condition not met within {timeout}s (last={last!r})")


def wait_import(client: Any, job_id: str, timeout: float = 60.0) -> dict[str, Any]:
    def done() -> dict[str, Any] | None:
        body = client.get(f"/api/v1/sources/imports/{job_id}").json()
        return body if body["status"] in ("completed", "failed", "interrupted") else None

    return wait_for(done, timeout)  # type: ignore[no-any-return]


def wait_replay(client: Any, timeout: float = 60.0) -> dict[str, Any]:
    def done() -> dict[str, Any] | None:
        state = client.get("/api/v1/replay").json()
        if state["current"] is None and state["recent"] and state["recent"][0]["status"] not in ("running", "paused"):
            return state["recent"][0]  # type: ignore[no-any-return]
        return None

    return wait_for(done, timeout)  # type: ignore[no-any-return]


@pytest.fixture()
def data_dir() -> Path:
    return _DATA_DIR

"""Start a disposable SENTINEL instance for the Playwright end-to-end suite.

Uses the *test* database (TEST_DATABASE_URL / TEST_MIGRATION_DATABASE_URL from
the environment or .env), wipes it by migrating down to base and back up, and
serves the built dashboard on 127.0.0.1:8741 with a fixed, test-only access token.

Never point this at a database that holds data you want to keep.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
E2E_PORT = int(os.environ.get("E2E_PORT", "8741"))
# Test-only credential for a throwaway local instance; not a secret.
E2E_TOKEN = os.environ.get("E2E_TOKEN", "e2e-owner-token-0123456789-abcdefghijkl")


def load_dotenv() -> None:
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def main() -> int:
    load_dotenv()
    app_db = os.environ.get("TEST_DATABASE_URL")
    owner_db = os.environ.get("TEST_MIGRATION_DATABASE_URL")
    if not app_db or not owner_db:
        print("TEST_DATABASE_URL and TEST_MIGRATION_DATABASE_URL are required for e2e.", file=sys.stderr)
        return 2
    data_dir = Path(tempfile.mkdtemp(prefix="sentinel-e2e-"))
    os.environ.update(
        {
            "APP_ENV": "test",
            "APP_HOST": "127.0.0.1",
            "APP_PORT": str(E2E_PORT),
            "DATABASE_URL": app_db,
            "MIGRATION_DATABASE_URL": owner_db,
            "SENTINEL_ACCESS_TOKEN": E2E_TOKEN,
            "ALLOWED_HOSTS": "127.0.0.1,localhost",
            "ALLOWED_ORIGINS": f"http://127.0.0.1:{E2E_PORT}",
            "DATA_DIR": str(data_dir),
            "LOCAL_IMPORTS_DIR": str(ROOT / "fixtures" / "imports"),
            "LOG_LEVEL": "WARNING",
        }
    )
    sys.path[:0] = [str(ROOT / "services" / "api"), str(ROOT / "services" / "detector")]

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ROOT / "services" / "api" / "alembic.ini"))
    cfg.attributes["database_url"] = owner_db
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    from sentinel_api.main import run

    run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Set up a local development environment for SENTINEL.

Usage:  python scripts/bootstrap.py [--no-dashboard] [--runtime-only]

Steps (standard library only, safe to re-run):
  1. create .venv if it does not exist (Python 3.12+ required)
  2. pip install the pinned requirements (requirements-dev.txt, or requirements.txt with --runtime-only)
  3. write .venv/.../site-packages/sentinel-dev.pth so services/api and services/detector import
  4. npm ci in apps/dashboard (skipped with --no-dashboard)
  5. create .env with random secrets via scripts/setup_env.py if it is missing

It installs only the versions pinned in this repository. It does not start containers
or touch the database.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / ".venv"


def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run(cmd: list[str], cwd: Path = ROOT) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


def site_packages(python: Path) -> Path:
    out = subprocess.run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        check=True,
        capture_output=True,
        text=True,
    )
    return Path(out.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-dashboard", action="store_true", help="skip npm ci for the dashboard")
    parser.add_argument("--runtime-only", action="store_true", help="install runtime requirements only")
    args = parser.parse_args()

    if sys.version_info < (3, 12):  # noqa: UP036 - may be launched by an older interpreter
        print(f"Python 3.12+ is required (found {sysconfig.get_python_version()}).", file=sys.stderr)
        return 1

    if not venv_python().exists():
        print(f"Creating virtual environment in {VENV}")
        venv.EnvBuilder(with_pip=True).create(VENV)
    python = venv_python()

    requirements = "requirements.txt" if args.runtime_only else "requirements-dev.txt"
    run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "-r", requirements])

    pth = site_packages(python) / "sentinel-dev.pth"
    pth.write_text(f"{ROOT / 'services' / 'api'}\n{ROOT / 'services' / 'detector'}\n", encoding="utf-8")
    print(f"Wrote {pth}")

    if not args.no_dashboard:
        npm = shutil.which("npm")
        if npm is None:
            print("npm not found: install Node.js 22+ or re-run with --no-dashboard.", file=sys.stderr)
            return 1
        run([npm, "ci", "--no-audit", "--no-fund"], cwd=ROOT / "apps" / "dashboard")

    if not (ROOT / ".env").exists():
        run([str(python), str(ROOT / "scripts" / "setup_env.py")])

    print("\nNext: docker compose up -d db, then .venv python -m sentinel_api.cli migrate (see README).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

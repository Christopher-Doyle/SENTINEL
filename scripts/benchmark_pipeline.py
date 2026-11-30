"""Measure end-to-end pipeline throughput on the disposable TEST database.

Usage:  python scripts/benchmark_pipeline.py [--seeds 5] [--scenario full-demo]

Resets the test database (TEST_MIGRATION_DATABASE_URL / TEST_DATABASE_URL from the
environment or .env), then generates the scenario for seeds 1..N and pushes every
event through the same code path as imports and replays. That path covers
normalisation, redaction, fingerprint dedupe, rule evaluation, correlation and the
database writes, in batches of 500. It prints wall-clock throughput and a JSON summary.
It never touches the main database.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv() -> None:
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seeds", type=int, default=5)
    parser.add_argument("--scenario", default="full-demo")
    args = parser.parse_args()

    load_dotenv()
    app_db, owner_db = os.environ.get("TEST_DATABASE_URL"), os.environ.get("TEST_MIGRATION_DATABASE_URL")
    if not app_db or not owner_db or "sentinel_test" not in app_db:
        print("TEST_DATABASE_URL must point at the disposable sentinel_test database.", file=sys.stderr)
        return 2
    os.environ.update({"DATABASE_URL": app_db, "MIGRATION_DATABASE_URL": owner_db, "LOG_LEVEL": "WARNING"})
    sys.path[:0] = [str(ROOT / "services" / "api"), str(ROOT / "services" / "detector")]

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ROOT / "services" / "api" / "alembic.ini"))
    cfg.attributes["database_url"] = owner_db
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    from sentinel_api.db import session_scope
    from sentinel_api.models import Source
    from sentinel_api.services.pipeline import Batch, RawItem, process_batch
    from sentinel_api.services.workflow import ensure_rules
    from sentinel_detector.synthetic import SCENARIO_DURATION, generate

    start = (datetime.now(UTC) - SCENARIO_DURATION).replace(microsecond=0)
    events = [e for seed in range(1, args.seeds + 1) for e in generate(args.scenario, seed, start)]
    with session_scope() as db:
        ensure_rules(db)
        source = Source(kind="synthetic", label="benchmark", authorised=True, is_demo=True)
        db.add(source)
        db.flush()
        source_id = source.id

    totals = {"accepted": 0, "duplicates": 0, "rejected": 0, "detections": 0, "incidents": 0, "batches": 0}
    started = time.perf_counter()
    for offset in range(0, len(events), 500):
        chunk = [RawItem(i + 1, e.record, dedupe_key=e.dedupe_key) for i, e in enumerate(events[offset : offset + 500])]
        with session_scope() as db:
            r = process_batch(db, Batch(source_id=source_id, source_kind="synthetic", is_demo=True, items=chunk))
        totals["accepted"] += r.accepted
        totals["duplicates"] += r.duplicates
        totals["rejected"] += r.rejected
        totals["detections"] += len(r.detections)
        totals["incidents"] += len(r.incidents_created)
        totals["batches"] += 1
    elapsed = time.perf_counter() - started

    summary = {
        "scenario": args.scenario,
        "seeds": args.seeds,
        "events_generated": len(events),
        **totals,
        "seconds": round(elapsed, 2),
        "events_per_second": round(len(events) / elapsed, 1),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

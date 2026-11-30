"""Operator command line: ``python -m sentinel_api.cli <command>``.

Commands
  migrate              apply database migrations (uses MIGRATION_DATABASE_URL)
  seed                 load a synthetic scenario immediately, without the web server
  purge                permanently delete demo/imported data (typed confirmation)
  maintenance          run retention and housekeeping once
  export-openapi PATH  write the OpenAPI schema to PATH
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from sentinel_api.config import get_settings
from sentinel_api.db import session_scope


def cmd_migrate(_: argparse.Namespace) -> int:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    from sentinel_api.models import Source
    from sentinel_api.services.audit import audit
    from sentinel_api.services.pipeline import Batch, RawItem, process_batch
    from sentinel_api.services.workflow import ensure_rules
    from sentinel_detector.synthetic import SCENARIO_DURATION, generate

    events = generate(args.scenario, args.seed, (datetime.now(UTC) - SCENARIO_DURATION).replace(microsecond=0))
    with session_scope() as db:
        ensure_rules(db)
        label = f"Synthetic seed: {args.scenario}"
        source = db.query(Source).filter_by(kind="synthetic", label=label).one_or_none()
        if source is None:
            source = Source(kind="synthetic", label=label, authorised=True, is_demo=True)
            db.add(source)
            db.flush()
        source_id = source.id
        audit(db, "seed.loaded", actor="cli", details={"scenario": args.scenario, "seed": args.seed})
    totals = {"accepted": 0, "duplicates": 0, "rejected": 0, "detections": 0, "incidents_created": 0}
    for start in range(0, len(events), 500):
        chunk = [
            RawItem(i + 1, e.record, dedupe_key=e.dedupe_key) for i, e in enumerate(events[start : start + 500], start)
        ]
        with session_scope() as db:
            r = process_batch(db, Batch(source_id=source_id, source_kind="synthetic", is_demo=True, items=chunk))
        totals["accepted"] += r.accepted
        totals["duplicates"] += r.duplicates
        totals["rejected"] += r.rejected
        totals["detections"] += len(r.detections)
        totals["incidents_created"] += len(r.incidents_created)
    print(json.dumps({"scenario": args.scenario, "seed": args.seed, **totals}))
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    from sentinel_api.services.workflow import purge

    with session_scope() as db:
        print(json.dumps(purge(db, args.scope, args.confirm, "cli")))
    return 0


def cmd_maintenance(_: argparse.Namespace) -> int:
    from sentinel_api.services.runtime import Runtime

    print(json.dumps(Runtime(get_settings()).run_maintenance()))
    return 0


def cmd_openapi(args: argparse.Namespace) -> int:
    from sentinel_api.main import create_app

    app = create_app(start_runtime=False)
    Path(args.path).write_text(json.dumps(app.openapi(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate").set_defaults(func=cmd_migrate)
    seed = sub.add_parser("seed")
    seed.add_argument(
        "--scenario", default="full-demo", choices=["full-demo", "credential-attack", "process-burst", "baseline"]
    )
    seed.add_argument("--seed", type=int, default=42)
    seed.set_defaults(func=cmd_seed)
    purge = sub.add_parser("purge")
    purge.add_argument("--scope", required=True, choices=["demo", "imported", "all"])
    purge.add_argument("--confirm", required=True, help="must equal 'PURGE <SCOPE>'")
    purge.set_defaults(func=cmd_purge)
    sub.add_parser("maintenance").set_defaults(func=cmd_maintenance)
    oa = sub.add_parser("export-openapi")
    oa.add_argument("path")
    oa.set_defaults(func=cmd_openapi)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

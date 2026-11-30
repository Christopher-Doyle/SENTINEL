"""Regenerate the bundled synthetic fixture files (deterministic).

Usage: python scripts/generate_fixtures.py

Writes:
  fixtures/replay/<scenario>-seed42.jsonl   transparent snapshot of each replay scenario
  fixtures/imports/sample-auth.jsonl        importable sample with a few deliberately malformed rows
  fixtures/imports/sample-host-activity.csv importable CSV sample
  fixtures/imports/hostile-content.jsonl    security sample: XSS/markup, secrets, prototype keys, oversized values

All identities are fabricated and all IPs are RFC 5737 documentation addresses.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "detector"))

from sentinel_detector.synthetic import SCENARIOS, generate  # noqa: E402

ANCHOR = datetime(2026, 11, 28, 8, 0, tzinfo=UTC)


def main() -> None:
    replay = ROOT / "fixtures" / "replay"
    imports = ROOT / "fixtures" / "imports"
    replay.mkdir(parents=True, exist_ok=True)
    imports.mkdir(parents=True, exist_ok=True)
    for scenario in SCENARIOS:
        with (replay / f"{scenario}-seed42.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
            for ev in generate(scenario, 42, ANCHOR):
                fh.write(json.dumps({"event_id": ev.dedupe_key, **ev.record}, separators=(",", ":")) + "\n")

    # Import sample: credential-attack events + deliberately malformed rows.
    lines = [
        json.dumps({"event_id": f"sample-{e.dedupe_key}", **e.record}, separators=(",", ":"))
        for e in generate("credential-attack", 7, ANCHOR)
    ]
    lines[3:3] = [
        '{"event_time": "2026-11-28T08:05:00", "kind": "auth.failure", "actor": "naive.time"}',
        '{"event_time": "2026-11-28T08:05:00Z", "kind": "auth.teleport", "actor": "bad.kind"}',
        '{"event_time": "2026-11-28T08:05:00Z", "kind": "auth.failure", "ip": "300.1.2.3"}',
        "this line is not json",
        '["an", "array", "not", "an", "object"]',
    ]
    (imports / "sample-auth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    with (imports / "sample-host-activity.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["event_time", "kind", "actor", "asset", "ip", "process", "geo_lat", "geo_lon", "geo_label"])
        for e in generate("process-burst", 11, ANCHOR):
            r = e.record
            proc = r["data"].get("process", {})
            geo = r["data"].get("geo", {})
            writer.writerow(
                [
                    r["event_time"],
                    r["kind"],
                    r["actor"] or "",
                    r["asset"] or "",
                    r["ip"] or "",
                    proc.get("name", "") if isinstance(proc, dict) else "",
                    geo.get("lat", ""),
                    geo.get("lon", ""),
                    geo.get("label", ""),
                ]
            )
        writer.writerow(["2026-11-28T09:00:00Z", "process.start", "too", "many", "columns", "x", "1", "2", "3", "4"])

    hostile = [
        {
            "event_time": "2026-11-28T08:10:00Z",
            "kind": "auth.failure",
            "actor": "<script>alert('actor')</script>",
            "asset": "web-01",
            "ip": "192.0.2.10",
            "data": {"user_agent": "<img src=x onerror=alert(document.cookie)>"},
        },
        {
            "event_time": "2026-11-28T08:10:01Z",
            "kind": "process.start",
            "actor": "eve",
            "asset": "web-01",
            "data": {
                "process": {"name": "cmd.exe", "command_line": "net user admin --password=Sup3rS3cret!"},
                "note": "[click me](javascript:alert(1)) **bold** | table | break",
            },
        },
        {
            "event_time": "2026-11-28T08:10:02Z",
            "kind": "auth.success",
            "actor": "eve",
            "ip": "192.0.2.11",
            "data": {"authorization": "Bearer abcdefghijklmnopqrstuvwxyz", "session_token": "deadbeef"},
        },
        {
            "event_time": "2026-11-28T08:10:03Z",
            "kind": "system.info",
            "asset": "web-01",
            "data": {"__proto__": {"isAdmin": True}},
        },
        {"event_time": "2026-11-28T08:10:04Z", "kind": "system.info", "asset": "web-01", "data": {"blob": "A" * 5000}},
        {
            "event_time": "2026-11-28T08:10:05Z",
            "kind": "auth.failure",
            "actor": "ａｄｍｉｎ",
            "ip": "192.0.2.12",
            "data": {"note": "full-width 'admin' folds to 'admin' via NFKC"},
        },
    ]
    (imports / "hostile-content.jsonl").write_text(
        "\n".join(json.dumps(h, ensure_ascii=False) for h in hostile) + "\n", encoding="utf-8", newline="\n"
    )
    print("fixtures regenerated")


if __name__ == "__main__":
    main()

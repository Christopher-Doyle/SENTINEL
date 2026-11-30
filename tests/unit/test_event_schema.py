"""Keep packages/event-schema in step with the Python normaliser (the source of truth).

No JSON Schema validator is a project dependency, so these tests compare the schema's
declared enums and limits with the code. They also check every bundled fixture record that
the normaliser accepts against the schema's top-level structure.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sentinel_api.services.ingestion import detect_format, iter_file
from sentinel_detector import SCHEMA_VERSION
from sentinel_detector import normalise as n
from sentinel_detector.envelope import EVENT_KINDS

ROOT = Path(__file__).resolve().parents[2]
SCHEMA: dict[str, Any] = json.loads((ROOT / "packages/event-schema/event.schema.json").read_text(encoding="utf-8"))
PROPS: dict[str, Any] = SCHEMA["properties"]
FIXTURES = sorted((ROOT / "fixtures").glob("*/*.jsonl")) + sorted((ROOT / "fixtures").glob("*/*.csv"))


def test_kinds_match_the_code() -> None:
    assert set(PROPS["kind"]["enum"]) == EVENT_KINDS


def test_schema_version_matches() -> None:
    assert SCHEMA_VERSION in PROPS["schema_version"]["enum"]


def test_limits_match_the_code() -> None:
    assert SCHEMA["maxProperties"] == n.MAX_KEYS
    assert PROPS["data"]["maxProperties"] == n.MAX_KEYS
    assert PROPS["event_id"]["maxLength"] == n.MAX_IDENTIFIER_LEN
    assert SCHEMA["$defs"]["identifier"]["maxLength"] == n.MAX_IDENTIFIER_LEN * 4
    assert set(n.TIME_FIELDS) == {alt["required"][0] for alt in SCHEMA["anyOf"]}
    assert set(n.RESERVED_FIELDS) <= set(PROPS)


def _conforms(record: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if len(record) > SCHEMA["maxProperties"]:
        problems.append("too many fields")
    if record.get("kind") not in PROPS["kind"]["enum"]:
        problems.append("kind")
    if not any(record.get(f) for f in n.TIME_FIELDS):
        problems.append("no timestamp")
    for field in ("actor", "asset"):
        value = record.get(field)
        limit = SCHEMA["$defs"]["identifier"]["maxLength"]
        if value is not None and (not isinstance(value, str) or len(value) > limit):
            problems.append(field)
    data = record.get("data")
    if data is not None and not isinstance(data, dict):
        problems.append("data")
    return problems


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_accepted_fixture_records_fit_the_schema(path: Path) -> None:
    ctx = n.SourceContext(source_kind="file_import", received_at=datetime.now(UTC), max_age=timedelta(days=3650))
    accepted = 0
    for item in iter_file(path, detect_format(path.name), 64 * 1024, 1_000_000):
        if item.record is None:
            continue
        try:
            n.normalise_record(item.record, ctx)
        except n.NormalisationError:
            continue  # deliberately malformed rows are exercised by the ingestion tests
        accepted += 1
        assert _conforms(item.record) == [], f"{path.name}:{item.line_no}"
    assert accepted > 0

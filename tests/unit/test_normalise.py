"""ST-F01/ST-F03: schema validation, timestamp handling, redaction and fingerprints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sentinel_detector.normalise import (
    MAX_DATA_BYTES,
    REDACTED,
    NormalisationError,
    SourceContext,
    normalise_identifier,
    normalise_record,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
CTX = SourceContext("file_import", NOW)


def rec(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "event_time": "2026-12-01T11:00:00Z",
        "kind": "auth.failure",
        "actor": "Liam.Chen",
        "asset": "VPN-GW-01",
        "ip": "203.0.113.66",
        "data": {"service": "vpn"},
    }
    base.update(overrides)
    return base


def test_valid_record_is_normalised_to_utc_and_casefolded() -> None:
    ev = normalise_record(rec(event_time="2026-12-01T13:00:00+02:00"), CTX)
    assert ev.event_time == datetime(2026, 12, 1, 11, 0, tzinfo=UTC)
    assert ev.actor == "liam.chen"
    assert ev.asset == "vpn-gw-01"
    assert ev.ip == "203.0.113.66"
    assert ev.schema_version == "1.0"
    assert len(ev.fingerprint) == 64 and len(ev.raw_hash) == 64


@pytest.mark.parametrize("field", ["timestamp", "time"])
def test_alternative_time_field_names(field: str) -> None:
    record = rec()
    record[field] = record.pop("event_time")
    assert normalise_record(record, CTX).event_time.hour == 11


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"event_time": "2026-12-01T11:00:00"}, "event_time"),  # naive / ambiguous local time
        ({"event_time": "yesterday"}, "event_time"),
        ({"event_time": None}, "event_time"),
        ({"event_time": (NOW + timedelta(minutes=10)).isoformat()}, "event_time"),  # future
        ({"event_time": (NOW - timedelta(days=4000)).isoformat()}, "event_time"),  # too old
        ({"kind": "auth.maybe"}, "kind"),
        ({"kind": None}, "kind"),
        ({"ip": "999.1.1.1"}, "ip"),
        ({"ip": "not-an-ip"}, "ip"),
        ({"actor": 42}, "actor"),
        ({"actor": "a" * 129}, "actor"),
        ({"actor": "bad\u0000actor"}, "actor"),
        ({"actor": "bidi" + chr(0x202E) + "evil"}, "actor"),
        ({"data": "not-an-object"}, "data"),
        ({"schema_version": "2.0"}, "schema_version"),
        ({"event_id": "x" * 200}, "event_id"),
    ],
)
def test_invalid_records_are_rejected_with_field(overrides: dict[str, object], field: str) -> None:
    with pytest.raises(NormalisationError) as exc:
        normalise_record(rec(**overrides), CTX)
    assert exc.value.field == field


def test_future_timestamp_within_skew_is_accepted() -> None:
    assert normalise_record(rec(event_time=(NOW + timedelta(minutes=4)).isoformat()), CTX)


def test_unicode_compatibility_forms_fold_to_one_actor() -> None:
    # Full-width "ＡＤＭＩＮ" must not evade per-actor thresholds as a distinct actor.
    assert normalise_identifier("ＡＤＭＩＮ", "actor") == "admin"
    assert normalise_identifier("  Admin  ", "actor") == "admin"


def test_excessively_long_username_rejected_after_normalisation() -> None:
    # U+FDFA expands to 18 characters under NFKC: length is checked after normalising.
    with pytest.raises(NormalisationError):
        normalise_identifier("ﷺ" * 8, "actor")
    with pytest.raises(NormalisationError):
        normalise_identifier("x" * 10_000, "actor")


def test_secret_fields_are_redacted_recursively_and_inline() -> None:
    ev = normalise_record(
        rec(
            data={
                "password": "hunter2",
                "nested": {"API-Key": "abc123", "ok": "value"},
                "command_line": "login.exe --password=hunter2 --user bob",
                "header": "Authorization: Bearer abcdefghijklmnop.qrs",
            }
        ),
        CTX,
    )
    assert ev.data["password"] == REDACTED
    assert ev.data["nested"]["API-Key"] == REDACTED
    assert ev.data["nested"]["ok"] == "value"
    assert "hunter2" not in ev.data["command_line"]
    assert "abcdefghijklmnop" not in ev.data["header"]
    assert "hunter2" not in str(ev.raw)
    assert set(ev.redacted_fields) >= {"data.password", "data.nested.API-Key"}


def test_extra_top_level_fields_fold_into_data_and_geo_is_coerced() -> None:
    ev = normalise_record(rec(geo_lat="-26.2", geo_lon="28.0", geo_label="JHB", service="sso"), CTX)
    assert ev.data["geo"] == {"lat": -26.2, "lon": 28.0, "label": "JHB"}
    assert ev.data["service"] == "vpn"  # explicit data wins over flat duplicate


@pytest.mark.parametrize(
    "data",
    [
        {"geo": {"lat": 91, "lon": 0}},
        {"geo": {"lat": "x", "lon": 0}},
        {"big": "x" * 3000},
        {"list": list(range(101))},
        {"deep": {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}},
        {"__proto__": {"polluted": True}},
        {"constructor": {"prototype": 1}},
        {"n": float("inf")},
        {"n": 2**60},
    ],
)
def test_hostile_or_oversized_data_is_rejected(data: dict[str, object]) -> None:
    with pytest.raises(NormalisationError):
        normalise_record(rec(data=data), CTX)


def test_total_data_size_limit() -> None:
    data = {f"k{i}": "x" * 1000 for i in range(20)}
    assert MAX_DATA_BYTES < 20 * 1000
    with pytest.raises(NormalisationError) as exc:
        normalise_record(rec(data=data), CTX)
    assert exc.value.field == "data"


def test_html_in_fields_is_stored_verbatim_as_text() -> None:
    payload = "<img src=x onerror=alert(1)><script>alert(2)</script>"
    ev = normalise_record(rec(data={"user_agent": payload}), CTX)
    assert ev.data["user_agent"] == payload  # escaping is the renderer's job; nothing is executed


def test_fingerprint_is_stable_and_source_specific() -> None:
    a = normalise_record(rec(), CTX)
    b = normalise_record(rec(data={"service": "vpn"}, actor="LIAM.CHEN"), CTX)
    assert a.fingerprint == b.fingerprint  # same canonical content
    c = normalise_record(rec(), SourceContext("synthetic", NOW))
    assert c.fingerprint != a.fingerprint
    d = normalise_record(rec(data={"service": "sso"}), CTX)
    assert d.fingerprint != a.fingerprint


def test_event_id_and_dedupe_key_fingerprints() -> None:
    x = normalise_record(rec(event_id="evt-1"), CTX)
    y = normalise_record(rec(event_id="evt-1", data={"service": "changed"}), CTX)
    assert x.fingerprint == y.fingerprint
    s1 = normalise_record(rec(), CTX, dedupe_key="full-demo:42:7")
    s2 = normalise_record(rec(actor="other"), CTX, dedupe_key="full-demo:42:7")
    assert s1.fingerprint == s2.fingerprint


def test_raw_hash_uses_original_bytes() -> None:
    raw = b'{"kind":"auth.failure"}'
    ev = normalise_record(rec(), CTX, raw_bytes=raw)
    import hashlib

    assert ev.raw_hash == hashlib.sha256(raw).hexdigest()

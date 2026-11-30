"""Validation, redaction and normalisation of untrusted telemetry records.

Every record that enters SENTINEL - from a synthetic replay or an imported
file - passes through :func:`normalise_record`. The function is strict by
design: anything ambiguous (naive timestamps, unknown kinds, oversized or
deeply nested fields, control characters) is rejected with a readable reason
instead of being guessed at (spec section 08: "Never infer missing data").
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel_detector import SCHEMA_VERSION
from sentinel_detector.envelope import EVENT_KINDS, NormalisedEvent

# --- limits -----------------------------------------------------------------
MAX_IDENTIFIER_LEN = 128
MAX_STRING_LEN = 2048
MAX_DATA_BYTES = 16 * 1024
MAX_DEPTH = 6
MAX_KEYS = 100
MAX_LIST_ITEMS = 100
MAX_KEY_LEN = 64
MAX_FUTURE_SKEW = timedelta(minutes=5)
DEFAULT_MAX_AGE = timedelta(days=3650)  # rejects clearly bogus timestamps (e.g. epoch 0)

TIME_FIELDS = ("event_time", "timestamp", "time")
RESERVED_FIELDS = frozenset({*TIME_FIELDS, "kind", "actor", "asset", "ip", "event_id", "data", "schema_version"})
REDACTED = "[REDACTED]"

# Keys whose values are always secret-bearing. Matching is on the normalised
# key name (lower-case, separators removed) so "API-Key" and "api_key" match.
_SECRET_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "privatekey",
    "credential",
    "otp",
)
# Linear-time patterns only (no nested quantifiers) - see ReDoS notes in
# docs/security-coverage-matrix.md.
_INLINE_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)(\s{0,3}[=:]\s{0,3})[^\s&;,'\"]{1,512}"
)
_BEARER = re.compile(r"(?i)\bbearer\s{1,3}[A-Za-z0-9._~+/-]{8,1024}={0,2}")


class NormalisationError(ValueError):
    """Raised when a record cannot be accepted. ``field`` names the culprit."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message


@dataclass(frozen=True, slots=True)
class SourceContext:
    """Where a record came from; part of the source-specific fingerprint."""

    source_kind: str  # "synthetic" | "file_import"
    received_at: datetime
    max_age: timedelta = DEFAULT_MAX_AGE


# --- helpers ----------------------------------------------------------------
def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def _has_control_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co"} for ch in value)


def normalise_identifier(value: Any, field: str) -> str | None:
    """NFKC-normalise, trim and case-fold actor/asset identifiers.

    NFKC folds compatibility characters (e.g. full-width ``ａｄｍｉｎ`` becomes
    ``admin``) so look-alike identifiers cannot split one actor into many and
    evade per-actor thresholds. Length is enforced *after* normalisation
    because normalisation can expand a string.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise NormalisationError(field, "must be a string")
    if len(value) > MAX_IDENTIFIER_LEN * 4:
        raise NormalisationError(field, f"exceeds {MAX_IDENTIFIER_LEN} characters")
    normalised = unicodedata.normalize("NFKC", value).strip().casefold()
    if not normalised:
        return None
    if len(normalised) > MAX_IDENTIFIER_LEN:
        raise NormalisationError(field, f"exceeds {MAX_IDENTIFIER_LEN} characters")
    if _has_control_chars(normalised):
        raise NormalisationError(field, "contains control or format characters")
    return normalised


def parse_event_time(value: Any, ctx: SourceContext) -> datetime:
    if value is None or value == "":
        raise NormalisationError("event_time", "is required")
    if not isinstance(value, str) or len(value) > 64:
        raise NormalisationError("event_time", "must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise NormalisationError("event_time", "is not a valid ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise NormalisationError("event_time", "has no timezone offset (ambiguous local time is rejected)")
    utc = parsed.astimezone(UTC)
    if utc > ctx.received_at + MAX_FUTURE_SKEW:
        raise NormalisationError("event_time", "is in the future beyond allowed clock skew")
    if utc < ctx.received_at - ctx.max_age:
        raise NormalisationError("event_time", "is older than the accepted import window")
    return utc


def parse_ip(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise NormalisationError("ip", "must be an IPv4 or IPv6 address string")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise NormalisationError("ip", "is not a valid IP address") from exc


def _is_secret_key(key: str) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", key.lower())
    return any(fragment in flat for fragment in _SECRET_KEY_FRAGMENTS)


def redact_string(value: str) -> tuple[str, bool]:
    redacted = _INLINE_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value)
    redacted = _BEARER.sub(f"Bearer {REDACTED}", redacted)
    return redacted, redacted != value


def sanitise_value(value: Any, path: str, depth: int, redacted: list[str]) -> Any:
    """Recursively validate JSON-compatible data, enforce limits, redact secrets."""
    if depth > MAX_DEPTH:
        raise NormalisationError(path, f"nesting deeper than {MAX_DEPTH} levels")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > 2**53:
            raise NormalisationError(path, "integer out of safe range")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise NormalisationError(path, "number must be finite")
        return value
    if isinstance(value, str):
        if len(value) > MAX_STRING_LEN:
            raise NormalisationError(path, f"string longer than {MAX_STRING_LEN} characters")
        cleaned, changed = redact_string(value)
        if changed:
            redacted.append(path)
        return cleaned
    if isinstance(value, list):
        if len(value) > MAX_LIST_ITEMS:
            raise NormalisationError(path, f"list longer than {MAX_LIST_ITEMS} items")
        return [sanitise_value(v, f"{path}[{i}]", depth + 1, redacted) for i, v in enumerate(value)]
    if isinstance(value, Mapping):
        if len(value) > MAX_KEYS:
            raise NormalisationError(path, f"object has more than {MAX_KEYS} keys")
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > MAX_KEY_LEN:
                raise NormalisationError(path, "object keys must be 1-64 character strings")
            if key == "__proto__" or key in {"constructor", "prototype"}:
                # Never let prototype-pollution style keys reach the browser.
                raise NormalisationError(f"{path}.{key}", "reserved key name is not allowed")
            child = f"{path}.{key}"
            if _is_secret_key(key) and item not in (None, ""):
                out[key] = REDACTED
                redacted.append(child)
                continue
            out[key] = sanitise_value(item, child, depth + 1, redacted)
        return out
    raise NormalisationError(path, f"unsupported value type {type(value).__name__}")


def _coerce_geo(data: dict[str, Any]) -> None:
    """Fold flat CSV columns ``geo_lat``/``geo_lon``/``geo_label`` into ``data.geo``."""
    if not any(k in data for k in ("geo_lat", "geo_lon", "geo_label")):
        return
    geo: dict[str, Any] = dict(data.get("geo") or {})
    for flat, key in (("geo_lat", "lat"), ("geo_lon", "lon"), ("geo_label", "label")):
        if flat in data:
            raw = data.pop(flat)
            if raw in (None, ""):
                continue
            if key == "label":
                geo[key] = raw
                continue
            try:
                geo[key] = float(raw)
            except (TypeError, ValueError) as exc:
                raise NormalisationError(f"data.geo.{key}", "must be numeric") from exc
    if geo:
        data["geo"] = geo


def _validate_geo(data: dict[str, Any]) -> None:
    geo = data.get("geo")
    if geo is None:
        return
    if not isinstance(geo, dict):
        raise NormalisationError("data.geo", "must be an object")
    lat, lon = geo.get("lat"), geo.get("lon")
    if lat is None and lon is None:
        return
    if not isinstance(lat, int | float) or not isinstance(lon, int | float):
        raise NormalisationError("data.geo", "lat and lon must both be numbers")
    if not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
        raise NormalisationError("data.geo", "coordinates out of range")


def normalise_record(
    record: Mapping[str, Any],
    ctx: SourceContext,
    *,
    raw_bytes: bytes | None = None,
    dedupe_key: str | None = None,
) -> NormalisedEvent:
    """Validate and normalise one untrusted record into the canonical envelope."""
    if not isinstance(record, Mapping):
        raise NormalisationError("record", "must be a JSON object")
    if len(record) > MAX_KEYS:
        raise NormalisationError("record", f"has more than {MAX_KEYS} fields")

    schema_version = record.get("schema_version", SCHEMA_VERSION)
    if schema_version not in (None, "", SCHEMA_VERSION):
        raise NormalisationError("schema_version", f"unsupported version (expected {SCHEMA_VERSION})")

    time_value = next((record[f] for f in TIME_FIELDS if record.get(f) not in (None, "")), None)
    event_time = parse_event_time(time_value, ctx)

    kind = record.get("kind")
    if not isinstance(kind, str) or kind.strip() not in EVENT_KINDS:
        raise NormalisationError("kind", f"must be one of {sorted(EVENT_KINDS)}")
    kind = kind.strip()

    actor = normalise_identifier(record.get("actor"), "actor")
    asset = normalise_identifier(record.get("asset"), "asset")
    ip = parse_ip(record.get("ip"))

    event_id = record.get("event_id")
    if event_id not in (None, ""):
        if not isinstance(event_id, str | int) or len(str(event_id)) > MAX_IDENTIFIER_LEN:
            raise NormalisationError("event_id", "must be a string of at most 128 characters")
        event_id = str(event_id)
    else:
        event_id = None

    raw_data = record.get("data")
    if raw_data is None:
        raw_data = {}
    if not isinstance(raw_data, Mapping):
        raise NormalisationError("data", "must be an object")
    merged: dict[str, Any] = dict(raw_data)
    for key, value in record.items():
        if key not in RESERVED_FIELDS and value not in (None, ""):
            merged.setdefault(key, value)
    _coerce_geo(merged)

    redacted: list[str] = []
    data = sanitise_value(merged, "data", 1, redacted)
    _validate_geo(data)
    if len(canonical_json(data).encode("utf-8")) > MAX_DATA_BYTES:
        raise NormalisationError("data", f"serialised size exceeds {MAX_DATA_BYTES} bytes")

    raw_redacted: list[str] = []
    raw_copy = sanitise_value(dict(record), "raw", 1, raw_redacted)

    raw_material = raw_bytes if raw_bytes is not None else canonical_json(dict(record)).encode()
    raw_hash = sha256_hex(raw_material)

    if dedupe_key:
        fingerprint = sha256_hex(f"v1|synthetic|{dedupe_key}")
    elif event_id:
        fingerprint = sha256_hex(f"v1|{ctx.source_kind}|id|{event_id}")
    else:
        content = canonical_json(
            {
                "event_time": event_time.isoformat(),
                "kind": kind,
                "actor": actor,
                "asset": asset,
                "ip": ip,
                "data": data,
            }
        )
        fingerprint = sha256_hex(f"v1|{ctx.source_kind}|content|{content}")

    return NormalisedEvent(
        event_time=event_time,
        kind=kind,
        actor=actor,
        asset=asset,
        ip=ip,
        data=data,
        raw=raw_copy,
        raw_hash=raw_hash,
        fingerprint=fingerprint,
        schema_version=SCHEMA_VERSION,
        redacted_fields=tuple(redacted),
    )


def utc_now() -> datetime:
    return datetime.now(UTC)

"""Canonical event envelope (schema v1.0).

The machine-readable JSON schema lives in ``packages/event-schema``; this
module is the Python source of truth that the schema file is checked against
in tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class EventKind(StrEnum):
    AUTH_SUCCESS = "auth.success"
    AUTH_FAILURE = "auth.failure"
    PROCESS_START = "process.start"
    NETWORK_CONNECTION = "network.connection"
    FILE_ACCESS = "file.access"
    SYSTEM_INFO = "system.info"


EVENT_KINDS: frozenset[str] = frozenset(k.value for k in EventKind)


@dataclass(frozen=True, slots=True)
class NormalisedEvent:
    """An immutable, validated event ready to be stored.

    ``fingerprint`` is the deduplication key; ``raw_hash`` is the SHA-256 of
    the original record bytes and is kept as tamper evidence.
    """

    event_time: datetime  # timezone-aware UTC
    kind: str
    actor: str | None
    asset: str | None
    ip: str | None
    data: dict[str, Any]
    raw: dict[str, Any]
    raw_hash: str
    fingerprint: str
    schema_version: str = "1.0"
    redacted_fields: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class RuleEvent:
    """Minimal projection of a stored event that detection rules consume."""

    id: str
    event_time: datetime
    kind: str
    actor: str | None
    asset: str | None
    ip: str | None
    data: dict[str, Any]
    is_demo: bool = False
    # Content-derived and stable across runs; breaks ties between events that share a
    # timestamp, because stored IDs are random UUIDs.
    fingerprint: str = ""

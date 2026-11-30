"""Incident state machine and correlation predicates (spec section 05)."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

STATUSES: tuple[str, ...] = ("open", "acknowledged", "investigating", "resolved", "reopened")
ACTIVE_STATUSES: frozenset[str] = frozenset({"open", "acknowledged", "investigating", "reopened"})
TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"acknowledged"}),
    "acknowledged": frozenset({"investigating"}),
    "investigating": frozenset({"resolved"}),
    "resolved": frozenset({"reopened"}),
    "reopened": frozenset({"investigating"}),
}
RESOLUTIONS: tuple[str, ...] = ("true_positive", "false_positive", "benign", "duplicate")
CORRELATION_WINDOW = timedelta(minutes=30)


class TransitionError(ValueError):
    pass


def allowed_transitions(status: str) -> list[str]:
    return sorted(TRANSITIONS.get(status, frozenset()))


def check_transition(current: str, target: str) -> None:
    if target not in STATUSES:
        raise TransitionError(f"unknown status '{target}'")
    if target == current:
        raise TransitionError(f"incident is already '{current}'")
    if target not in TRANSITIONS.get(current, frozenset()):
        allowed = ", ".join(allowed_transitions(current)) or "none"
        raise TransitionError(f"cannot move from '{current}' to '{target}' (allowed: {allowed})")


@dataclass(frozen=True, slots=True)
class IncidentSpan:
    first_seen: datetime
    last_seen: datetime
    actors: frozenset[str]
    assets: frozenset[str]
    status: str


def correlates(
    span: IncidentSpan,
    actor: str | None,
    asset: str | None,
    window_start: datetime,
    window_end: datetime,
    window: timedelta = CORRELATION_WINDOW,
) -> bool:
    """A detection joins an active incident sharing an actor or asset whose
    activity overlaps the detection window, padded by ``window``."""
    if span.status not in ACTIVE_STATUSES:
        return False
    shares_entity = (actor is not None and actor in span.actors) or (asset is not None and asset in span.assets)
    if not shares_entity:
        return False
    return window_start <= span.last_seen + window and window_end >= span.first_seen - window


# --- export masking -------------------------------------------------------
def mask_identifier(value: str | None, salt: str = "sentinel") -> str | None:
    """Mask a username/host while keeping a stable correlation suffix."""
    if not value:
        return value
    digest = hashlib.sha256(f"{salt}|{value}".encode()).hexdigest()[:6]
    visible = value[:2] if len(value) > 4 else value[:1]
    return f"{visible}***#{digest}"


def mask_ip(value: str | None) -> str | None:
    if not value:
        return value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "***"
    if ip.version == 4:
        parts = str(ip).split(".")
        return ".".join([*parts[:3], "x"])
    network = ipaddress.ip_network(f"{ip}/48", strict=False)
    return f"{network.network_address}/48"


def dedupe_preserving(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

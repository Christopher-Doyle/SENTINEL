"""Deterministic, explainable detection rules (spec section 08).

Each rule is a pure function of (events, config, context). Rules never touch
storage; the API service loads the relevant event window, passes it in and
persists the returned :class:`DetectionCandidate` objects. Thresholds are
configurable and validated against each rule's declared :class:`Param`
bounds, so an operator cannot configure a rule into a nonsensical state.
"""

from __future__ import annotations

import itertools
import math
import re
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sentinel_detector.envelope import EventKind, RuleEvent
from sentinel_detector.normalise import sha256_hex
from sentinel_detector.scoring import SEVERITIES, RiskScore, ScoreComponent, compute_score

MAX_EVIDENCE = 50

PRIVILEGED_PATTERN = re.compile(r"^(root|admin|administrator|sa)$|admin|^svc[-_.]|[-_.]adm$")
LOLBINS = frozenset(
    {
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "cmd.exe",
        "certutil.exe",
        "vssadmin.exe",
        "wmic.exe",
        "whoami.exe",
        "net.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "bitsadmin.exe",
        "schtasks.exe",
        "curl",
        "wget",
        "nc",
    }
)


class RuleConfigError(ValueError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    kind: str  # "int" | "float" | "bool"
    default: int | float | bool
    minimum: float | None = None
    maximum: float | None = None
    unit: str = ""
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "default": self.default,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "unit": self.unit,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class PriorDetection:
    """A previously emitted detection that other rules may build on."""

    rule_id: str
    actor: str | None
    ip: str | None
    trigger_time: datetime
    fingerprint: str
    evidence_ids: tuple[str, ...] = ()


@dataclass(slots=True)
class RuleContext:
    """State a rule needs beyond the event window.

    ``existing_triggers`` maps ``(rule_id, key)`` to trigger times already
    persisted, which makes suppression order-independent and re-evaluation of
    an overlapping window idempotent.
    """

    existing_triggers: dict[tuple[str, str], list[datetime]] = field(default_factory=dict)
    prior_detections: list[PriorDetection] = field(default_factory=list)

    def suppressed(self, rule_id: str, key: str, at: datetime, window: timedelta) -> bool:
        return any(abs(at - t) < window for t in self.existing_triggers.get((rule_id, key), ()))

    def record(self, rule_id: str, key: str, at: datetime) -> None:
        self.existing_triggers.setdefault((rule_id, key), []).append(at)


@dataclass(frozen=True, slots=True)
class DetectionCandidate:
    rule_id: str
    title: str
    rationale: str
    key: str
    actor: str | None
    asset: str | None
    ip: str | None
    window_start: datetime
    window_end: datetime
    evidence_ids: tuple[str, ...]
    score: RiskScore
    confidence: float
    explanation: dict[str, Any]
    fingerprint: str
    related_fingerprints: tuple[str, ...] = ()


def is_privileged(actor: str | None) -> bool:
    return bool(actor and PRIVILEGED_PATTERN.search(actor))


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance using the mean Earth radius (IUGG, 6371.0088 km)."""
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _geo(event: RuleEvent) -> tuple[float, float, str | None] | None:
    geo = event.data.get("geo")
    if not isinstance(geo, Mapping):
        return None
    lat, lon = geo.get("lat"), geo.get("lon")
    if not isinstance(lat, int | float) or not isinstance(lon, int | float):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    label = geo.get("label")
    return float(lat), float(lon), label if isinstance(label, str) else None


def _process_name(event: RuleEvent) -> str | None:
    proc = event.data.get("process")
    name: Any = proc.get("name") if isinstance(proc, Mapping) else proc
    if not isinstance(name, str):
        name = event.data.get("image")
    if not isinstance(name, str) or not name:
        return None
    return re.split(r"[\\/]", name)[-1].lower()


def event_order(event: RuleEvent) -> tuple[datetime, str, str]:
    """Deterministic evaluation order: time, then content fingerprint, then ID."""
    return (event.event_time, event.fingerprint, event.id)


def _fingerprint(rule_id: str, key: str, trigger_id: str) -> str:
    return sha256_hex(f"detection|{rule_id}|{key}|{trigger_id}")


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


class Rule:
    id: str = ""
    name: str = ""
    description: str = ""
    default_severity: str = "medium"
    attack_reference: str = ""
    params: tuple[Param, ...] = ()
    kinds: frozenset[str] = frozenset()
    entity: str = "actor"  # which entity this rule's key is built from

    # -- configuration --------------------------------------------------
    def default_config(self) -> dict[str, Any]:
        return {p.name: p.default for p in self.params}

    def validate_config(self, config: Mapping[str, Any]) -> dict[str, Any]:
        known = {p.name: p for p in self.params}
        unknown = set(config) - set(known)
        if unknown:
            raise RuleConfigError(sorted(unknown)[0], "is not a parameter of this rule")
        merged = self.default_config()
        for name, value in config.items():
            param = known[name]
            if param.kind == "bool":
                if not isinstance(value, bool):
                    raise RuleConfigError(name, "must be true or false")
            elif param.kind == "int":
                if isinstance(value, bool) or not isinstance(value, int):
                    raise RuleConfigError(name, "must be an integer")
            elif isinstance(value, bool) or not isinstance(value, int | float):
                raise RuleConfigError(name, "must be a number")
            if param.kind != "bool":
                if not math.isfinite(float(value)):
                    raise RuleConfigError(name, "must be finite")
                if param.minimum is not None and value < param.minimum:
                    raise RuleConfigError(name, f"must be >= {param.minimum:g}")
                if param.maximum is not None and value > param.maximum:
                    raise RuleConfigError(name, f"must be <= {param.maximum:g}")
            merged[name] = value
        return merged

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(minutes=15)

    def evaluate(
        self,
        events: Sequence[RuleEvent],
        config: Mapping[str, Any],
        severity: str,
        ctx: RuleContext,
    ) -> list[DetectionCandidate]:
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "default_severity": self.default_severity,
            "attack_reference": self.attack_reference,
            "entity": self.entity,
            "event_kinds": sorted(self.kinds),
            "params": [p.to_dict() for p in self.params],
        }


class BruteForceRule(Rule):
    """ST-R001 - repeated failed authentication (password guessing)."""

    id = "ST-R001"
    name = "Repeated failed authentication"
    description = (
        "At least N failed authentication events for the same actor and source IP "
        "within a rolling window. Emits at most once per suppression period per key."
    )
    default_severity = "high"
    attack_reference = "MITRE ATT&CK T1110 (Brute Force)"
    kinds = frozenset({EventKind.AUTH_FAILURE.value})
    params = (
        Param("threshold", "int", 8, 2, 1000, "events", "Failed attempts required in the window."),
        Param("window_seconds", "int", 300, 10, 86400, "seconds", "Rolling window length."),
        Param("suppress_seconds", "int", 600, 0, 86400, "seconds", "Minimum gap between alerts per key."),
    )

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(seconds=config["window_seconds"] + config["suppress_seconds"])

    def evaluate(self, events, config, severity, ctx):  # type: ignore[no-untyped-def]
        threshold = config["threshold"]
        window = timedelta(seconds=config["window_seconds"])
        suppress = timedelta(seconds=config["suppress_seconds"])
        groups: dict[tuple[str, str], list[RuleEvent]] = defaultdict(list)
        for e in events:
            if e.kind == EventKind.AUTH_FAILURE and e.actor and e.ip:
                groups[(e.actor, e.ip)].append(e)
        out: list[DetectionCandidate] = []
        for (actor, ip), items in sorted(groups.items()):
            items.sort(key=event_order)
            key = f"actor={actor}|ip={ip}"
            win: deque[RuleEvent] = deque()
            for e in items:
                win.append(e)
                while e.event_time - win[0].event_time > window:
                    win.popleft()
                if len(win) < threshold or ctx.suppressed(self.id, key, e.event_time, suppress):
                    continue
                ctx.record(self.id, key, e.event_time)
                evidence = list(win)[-MAX_EVIDENCE:]
                span = (e.event_time - win[0].event_time).total_seconds()
                modifiers: list[ScoreComponent] = []
                if is_privileged(actor):
                    modifiers.append(
                        ScoreComponent("Privileged account", 15, "Actor name matches a privileged-account pattern.")
                    )
                if span < 60:
                    modifiers.append(
                        ScoreComponent(
                            "Automated cadence",
                            10,
                            f"{len(win)} failures within {span:.0f}s suggests scripted attempts.",
                        )
                    )
                score = compute_score(severity, modifiers)
                confidence = round(min(0.95, 0.7 + (0.1 if span < 60 else 0) + 0.02 * (len(win) - threshold)), 2)
                out.append(
                    DetectionCandidate(
                        rule_id=self.id,
                        title=f"Password guessing against {actor} from {ip}",
                        rationale=(
                            f"{len(win)} failed authentication attempts for actor '{actor}' from {ip} "
                            f"within {span:.0f}s (threshold: {threshold} in {config['window_seconds']}s)."
                        ),
                        key=key,
                        actor=actor,
                        asset=e.asset,
                        ip=ip,
                        window_start=win[0].event_time,
                        window_end=e.event_time,
                        evidence_ids=tuple(x.id for x in evidence),
                        score=score,
                        confidence=confidence,
                        explanation={
                            "observed": {"failures": len(win), "span_seconds": round(span, 1)},
                            "thresholds": dict(config),
                            "trigger_event_id": e.id,
                            "summary": "Threshold reached for failed authentication on the same actor and source IP.",
                        },
                        fingerprint=_fingerprint(self.id, key, e.id),
                    )
                )
        return out


class SuspiciousSuccessRule(Rule):
    """ST-R002 - successful login shortly after a brute-force detection."""

    id = "ST-R002"
    name = "Successful login after password guessing"
    description = (
        "A successful authentication for the same actor within N seconds after an "
        "ST-R001 detection. Elevated severity: the guessing may have succeeded."
    )
    default_severity = "critical"
    attack_reference = "MITRE ATT&CK T1110 / T1078 (Valid Accounts)"
    kinds = frozenset({EventKind.AUTH_SUCCESS.value})
    params = (Param("within_seconds", "int", 120, 5, 3600, "seconds", "Max delay after the brute-force detection."),)

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(seconds=config["within_seconds"] + 900)

    def evaluate(self, events, config, severity, ctx):  # type: ignore[no-untyped-def]
        within = timedelta(seconds=config["within_seconds"])
        priors = [p for p in ctx.prior_detections if p.rule_id == BruteForceRule.id and p.actor]
        out: list[DetectionCandidate] = []
        successes = sorted(
            (e for e in events if e.kind == EventKind.AUTH_SUCCESS and e.actor),
            key=event_order,
        )
        for e in successes:
            matches = [
                p for p in priors if p.actor == e.actor and timedelta(0) <= e.event_time - p.trigger_time <= within
            ]
            if not matches:
                continue
            prior = min(matches, key=lambda p: e.event_time - p.trigger_time)
            key = f"actor={e.actor}|success={e.id}"
            if ctx.suppressed(self.id, key, e.event_time, timedelta(seconds=1)):
                continue
            ctx.record(self.id, key, e.event_time)
            delay = (e.event_time - prior.trigger_time).total_seconds()
            modifiers: list[ScoreComponent] = []
            same_ip = prior.ip is not None and prior.ip == e.ip
            if same_ip:
                modifiers.append(
                    ScoreComponent("Same source IP", 5, "Success came from the IP that produced the failures.")
                )
            if is_privileged(e.actor):
                modifiers.append(
                    ScoreComponent("Privileged account", 5, "Actor name matches a privileged-account pattern.")
                )
            score = compute_score(severity, modifiers)
            out.append(
                DetectionCandidate(
                    rule_id=self.id,
                    title=f"Successful login for {e.actor} after password guessing",
                    rationale=(
                        f"Actor '{e.actor}' authenticated successfully from {e.ip or 'an unknown IP'} "
                        f"{delay:.0f}s after a brute-force detection (limit {config['within_seconds']}s)."
                    ),
                    key=key,
                    actor=e.actor,
                    asset=e.asset,
                    ip=e.ip,
                    window_start=prior.trigger_time,
                    window_end=e.event_time,
                    evidence_ids=(*prior.evidence_ids[-5:], e.id),
                    score=score,
                    confidence=0.9 if same_ip else 0.75,
                    explanation={
                        "observed": {"delay_seconds": round(delay, 1), "same_source_ip": same_ip},
                        "thresholds": dict(config),
                        "trigger_event_id": e.id,
                        "related_rule": BruteForceRule.id,
                        "summary": "Success shortly after repeated failures can indicate a guessed credential.",
                    },
                    fingerprint=_fingerprint(self.id, key, e.id),
                    related_fingerprints=(prior.fingerprint,),
                )
            )
        return out


class ImpossibleTravelRule(Rule):
    """ST-R003 - successive successful logins implying an impossible speed.

    Uses *simulated* coordinates only by default (``synthetic_only``): SENTINEL
    does not perform IP geolocation lookups.
    """

    id = "ST-R003"
    name = "Impossible travel (simulated coordinates)"
    description = (
        "Compares the locations of successive successful logins for an actor using "
        "great-circle distance; flags implied travel speeds above the threshold."
    )
    default_severity = "medium"
    attack_reference = "MITRE ATT&CK T1078 (Valid Accounts)"
    kinds = frozenset({EventKind.AUTH_SUCCESS.value})
    params = (
        Param("max_speed_kmh", "float", 900.0, 100, 20000, "km/h", "Speed above which travel is implausible."),
        Param("min_distance_km", "float", 100.0, 0, 5000, "km", "Ignore location changes below this distance."),
        Param("max_gap_hours", "int", 12, 1, 168, "hours", "How far back to look for the previous login."),
        Param("synthetic_only", "bool", True, None, None, "", "Only evaluate demo events with simulated coordinates."),
    )

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(hours=config["max_gap_hours"])

    def evaluate(self, events, config, severity, ctx):  # type: ignore[no-untyped-def]
        max_speed = float(config["max_speed_kmh"])
        min_km = float(config["min_distance_km"])
        max_gap = timedelta(hours=config["max_gap_hours"])
        by_actor: dict[str, list[RuleEvent]] = defaultdict(list)
        for e in events:
            if e.kind != EventKind.AUTH_SUCCESS or not e.actor:
                continue
            if config["synthetic_only"] and not e.is_demo:
                continue
            if _geo(e) is not None:
                by_actor[e.actor].append(e)
        out: list[DetectionCandidate] = []
        for actor, items in sorted(by_actor.items()):
            items.sort(key=event_order)
            for prev, cur in itertools.pairwise(items):
                elapsed = cur.event_time - prev.event_time
                if elapsed > max_gap:
                    continue
                g1, g2 = _geo(prev), _geo(cur)
                assert g1 is not None and g2 is not None
                distance = haversine_km(g1[0], g1[1], g2[0], g2[1])
                if distance < min_km:
                    continue
                hours = elapsed.total_seconds() / 3600
                speed = math.inf if hours <= 0 else distance / hours
                if speed <= max_speed:
                    continue
                key = f"actor={actor}|login={cur.id}"
                if ctx.suppressed(self.id, key, cur.event_time, timedelta(seconds=1)):
                    continue
                ctx.record(self.id, key, cur.event_time)
                ratio = math.inf if math.isinf(speed) else speed / max_speed
                modifiers: list[ScoreComponent] = []
                if ratio >= 5:
                    modifiers.append(ScoreComponent("Extreme speed", 15, "Implied speed is at least 5x the threshold."))
                elif ratio >= 2:
                    modifiers.append(ScoreComponent("High speed", 10, "Implied speed is at least 2x the threshold."))
                if is_privileged(actor):
                    modifiers.append(
                        ScoreComponent("Privileged account", 10, "Actor name matches a privileged-account pattern.")
                    )
                score = compute_score(severity, modifiers)
                speed_text = "instantaneous" if math.isinf(speed) else f"{speed:,.0f} km/h"
                out.append(
                    DetectionCandidate(
                        rule_id=self.id,
                        title=f"Impossible travel for {actor} (simulated)",
                        rationale=(
                            f"Successive logins for '{actor}' are {distance:,.0f} km apart "
                            f"({g1[2] or 'unlabelled'} -> {g2[2] or 'unlabelled'}) after "
                            f"{elapsed.total_seconds() / 60:.1f} min, implying {speed_text} "
                            f"(threshold {max_speed:,.0f} km/h). Coordinates are simulated."
                        ),
                        key=key,
                        actor=actor,
                        asset=cur.asset,
                        ip=cur.ip,
                        window_start=prev.event_time,
                        window_end=cur.event_time,
                        evidence_ids=(prev.id, cur.id),
                        score=score,
                        confidence=0.6 if cur.is_demo else 0.5,
                        explanation={
                            "observed": {
                                "distance_km": round(distance, 1),
                                "elapsed_minutes": round(elapsed.total_seconds() / 60, 2),
                                "implied_speed_kmh": None if math.isinf(speed) else round(speed, 1),
                                "from": {"lat": g1[0], "lon": g1[1], "label": g1[2]},
                                "to": {"lat": g2[0], "lon": g2[1], "label": g2[2]},
                            },
                            "thresholds": dict(config),
                            "trigger_event_id": cur.id,
                            "summary": "Location data is simulated demo data; no geolocation lookup is performed.",
                        },
                        fingerprint=_fingerprint(self.id, key, cur.id),
                    )
                )
        return out


class ProcessBurstRule(Rule):
    """ST-R004 - anomalous burst of process starts on one asset."""

    id = "ST-R004"
    name = "Anomalous process burst"
    description = (
        "More than N process_start events on the same asset within a rolling window. "
        "Living-off-the-land binaries in the burst raise the score."
    )
    default_severity = "medium"
    attack_reference = "MITRE ATT&CK T1059 (Command and Scripting Interpreter)"
    kinds = frozenset({EventKind.PROCESS_START.value})
    entity = "asset"
    params = (
        Param("threshold", "int", 30, 2, 10000, "events", "Alert when the count is strictly greater than this."),
        Param("window_seconds", "int", 60, 5, 3600, "seconds", "Rolling window length."),
        Param("suppress_seconds", "int", 600, 0, 86400, "seconds", "Minimum gap between alerts per asset."),
    )

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(seconds=config["window_seconds"] + config["suppress_seconds"])

    def evaluate(self, events, config, severity, ctx):  # type: ignore[no-untyped-def]
        threshold = config["threshold"]
        window = timedelta(seconds=config["window_seconds"])
        suppress = timedelta(seconds=config["suppress_seconds"])
        groups: dict[str, list[RuleEvent]] = defaultdict(list)
        for e in events:
            if e.kind == EventKind.PROCESS_START and e.asset:
                groups[e.asset].append(e)
        out: list[DetectionCandidate] = []
        for asset, items in sorted(groups.items()):
            items.sort(key=event_order)
            key = f"asset={asset}"
            win: deque[RuleEvent] = deque()
            for e in items:
                win.append(e)
                while e.event_time - win[0].event_time > window:
                    win.popleft()
                if len(win) <= threshold or ctx.suppressed(self.id, key, e.event_time, suppress):
                    continue
                ctx.record(self.id, key, e.event_time)
                names = [n for n in (_process_name(x) for x in win) if n]
                lol = sorted({n for n in names if n in LOLBINS})
                lol_count = sum(1 for n in names if n in LOLBINS)
                actors = sorted({x.actor for x in win if x.actor})
                modifiers: list[ScoreComponent] = []
                if lol:
                    modifiers.append(
                        ScoreComponent(
                            "Living-off-the-land binaries",
                            min(20, 5 + lol_count // 2),
                            f"{lol_count} of {len(win)} processes are dual-use tools ({', '.join(lol[:5])}).",
                        )
                    )
                if len(actors) == 1 and is_privileged(actors[0]):
                    modifiers.append(
                        ScoreComponent("Privileged account", 10, "All processes ran as a privileged account.")
                    )
                score = compute_score(severity, modifiers)
                span = (e.event_time - win[0].event_time).total_seconds()
                out.append(
                    DetectionCandidate(
                        rule_id=self.id,
                        title=f"Process burst on {asset}",
                        rationale=(
                            f"{len(win)} process starts on asset '{asset}' within {span:.0f}s "
                            f"(threshold: more than {threshold} in {config['window_seconds']}s)."
                        ),
                        key=key,
                        actor=actors[0] if len(actors) == 1 else None,
                        asset=asset,
                        ip=e.ip,
                        window_start=win[0].event_time,
                        window_end=e.event_time,
                        evidence_ids=tuple(x.id for x in list(win)[-MAX_EVIDENCE:]),
                        score=score,
                        confidence=0.8 if lol else 0.6,
                        explanation={
                            "observed": {
                                "process_starts": len(win),
                                "span_seconds": round(span, 1),
                                "distinct_processes": len(set(names)),
                                "lolbins": lol,
                                "actors": actors[:10],
                            },
                            "thresholds": dict(config),
                            "trigger_event_id": e.id,
                            "summary": "Unusually many processes started on one asset in a short window.",
                        },
                        fingerprint=_fingerprint(self.id, key, e.id),
                    )
                )
        return out


@dataclass(frozen=True, slots=True)
class MinuteBucket:
    start: datetime
    count: int
    sample_ids: tuple[str, ...] = ()
    is_demo: bool = False


class VolumeAnomalyRule(Rule):
    """ST-R005 (P1, ST-F09) - statistical baseline of event volume per minute."""

    id = "ST-R005"
    name = "Event volume anomaly (statistical baseline)"
    description = (
        "Compares each minute's event count with the mean and standard deviation of the "
        "preceding baseline minutes (z-score). Disabled by default; optional P1 capability."
    )
    default_severity = "low"
    attack_reference = "Operational anomaly (no specific technique)"
    kinds = frozenset()
    entity = "global"
    params = (
        Param("baseline_minutes", "int", 30, 5, 1440, "minutes", "Number of preceding minutes in the baseline."),
        Param("z_threshold", "float", 3.0, 1.0, 20.0, "sigma", "Standard deviations above the mean to alert."),
        Param("min_events", "int", 50, 1, 1000000, "events", "Minimum events in the minute to alert."),
        Param("suppress_seconds", "int", 900, 0, 86400, "seconds", "Minimum gap between alerts."),
    )

    def lookback(self, config: Mapping[str, Any]) -> timedelta:
        return timedelta(minutes=config["baseline_minutes"] + 1)

    def evaluate(self, events, config, severity, ctx):  # type: ignore[no-untyped-def]
        return []  # aggregate rule - see evaluate_series

    def evaluate_series(
        self,
        buckets: Sequence[MinuteBucket],
        config: Mapping[str, Any],
        severity: str,
        ctx: RuleContext,
    ) -> list[DetectionCandidate]:
        n = config["baseline_minutes"]
        z_threshold = float(config["z_threshold"])
        suppress = timedelta(seconds=config["suppress_seconds"])
        ordered = sorted(buckets, key=lambda b: b.start)
        out: list[DetectionCandidate] = []
        for i in range(n, len(ordered)):
            current = ordered[i]
            baseline = [b.count for b in ordered[i - n : i]]
            if current.count < config["min_events"]:
                continue
            mean = sum(baseline) / n
            variance = sum((c - mean) ** 2 for c in baseline) / n
            # Poisson fallback keeps a flat baseline from dividing by zero.
            std = math.sqrt(variance) if variance > 0 else max(1.0, math.sqrt(mean))
            z = (current.count - mean) / std
            key = "global"
            if z < z_threshold or ctx.suppressed(self.id, key, current.start, suppress):
                continue
            ctx.record(self.id, key, current.start)
            score = compute_score(
                severity,
                [ScoreComponent("Large deviation", 10, f"z-score {z:.1f} is at least 2x the threshold.")]
                if z >= 2 * z_threshold
                else [],
            )
            out.append(
                DetectionCandidate(
                    rule_id=self.id,
                    title=f"Event volume spike at {_iso(current.start)}",
                    rationale=(
                        f"{current.count} events in one minute versus a baseline mean of {mean:.1f} "
                        f"(std {std:.1f}) over {n} minutes; z-score {z:.1f} >= {z_threshold:g}."
                    ),
                    key=key,
                    actor=None,
                    asset=None,
                    ip=None,
                    window_start=current.start,
                    window_end=current.start + timedelta(minutes=1),
                    evidence_ids=current.sample_ids[:MAX_EVIDENCE],
                    score=score,
                    confidence=0.5,
                    explanation={
                        "observed": {
                            "count": current.count,
                            "mean": round(mean, 2),
                            "std": round(std, 2),
                            "z": round(z, 2),
                        },
                        "thresholds": dict(config),
                        "summary": "Statistical baseline only; volume changes are frequently benign.",
                    },
                    fingerprint=_fingerprint(self.id, key, _iso(current.start)),
                )
            )
        return out


RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        BruteForceRule(),
        SuspiciousSuccessRule(),
        ImpossibleTravelRule(),
        ProcessBurstRule(),
        VolumeAnomalyRule(),
    )
}
DEFAULT_ENABLED: dict[str, bool] = {"ST-R005": False}


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError as exc:
        raise KeyError(f"unknown rule {rule_id}") from exc


@dataclass(frozen=True, slots=True)
class ActiveRule:
    rule: Rule
    config: Mapping[str, Any]
    severity: str
    version: int = 1


def run_event_rules(
    active: Iterable[ActiveRule], events: Sequence[RuleEvent], ctx: RuleContext
) -> list[tuple[ActiveRule, DetectionCandidate]]:
    """Run event-window rules in dependency order (ST-R001 before ST-R002)."""
    order = {rid: i for i, rid in enumerate(RULES)}
    results: list[tuple[ActiveRule, DetectionCandidate]] = []
    for ar in sorted(active, key=lambda a: order.get(a.rule.id, 99)):
        if ar.severity not in SEVERITIES:
            raise RuleConfigError("severity", "unknown severity")
        if isinstance(ar.rule, VolumeAnomalyRule):
            continue
        found = ar.rule.evaluate(events, ar.config, ar.severity, ctx)
        for cand in found:
            results.append((ar, cand))
            if cand.rule_id == BruteForceRule.id:
                ctx.prior_detections.append(
                    PriorDetection(
                        rule_id=cand.rule_id,
                        actor=cand.actor,
                        ip=cand.ip,
                        trigger_time=cand.window_end,
                        fingerprint=cand.fingerprint,
                        evidence_ids=cand.evidence_ids,
                    )
                )
    return results

"""ST-F04 / ST-N02: every detection threshold boundary, plus explanations."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

from sentinel_detector.envelope import RuleEvent
from sentinel_detector.rules import (
    RULES,
    ActiveRule,
    BruteForceRule,
    ImpossibleTravelRule,
    MinuteBucket,
    ProcessBurstRule,
    RuleConfigError,
    RuleContext,
    SuspiciousSuccessRule,
    VolumeAnomalyRule,
    haversine_km,
    run_event_rules,
)

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
JHB = {"lat": -26.2041, "lon": 28.0473, "label": "JHB"}
FRA = {"lat": 50.1109, "lon": 8.6821, "label": "FRA"}
CPT = {"lat": -33.9249, "lon": 18.4241, "label": "CPT"}


def ev(
    i: int,
    seconds: float,
    kind: str,
    actor: str | None = "liam.chen",
    ip: str | None = "203.0.113.66",
    asset: str | None = "vpn-gw-01",
    data: dict | None = None,
    demo: bool = True,
) -> RuleEvent:
    return RuleEvent(
        id=f"e{i}",
        event_time=T0 + timedelta(seconds=seconds),
        kind=kind,
        actor=actor,
        asset=asset,
        ip=ip,
        data=data or {},
        is_demo=demo,
    )


def failures(
    n: int, spacing: float, start: float = 0, actor: str = "liam.chen", ip: str = "203.0.113.66"
) -> list[RuleEvent]:
    return [ev(int(start) * 1000 + i, start + i * spacing, "auth.failure", actor=actor, ip=ip) for i in range(n)]


def run(rule, events, config=None, ctx=None, severity=None):  # type: ignore[no-untyped-def]
    cfg = rule.validate_config(config or {})
    return rule.evaluate(events, cfg, severity or rule.default_severity, ctx or RuleContext())


# --- ST-R001 -----------------------------------------------------------------------------------
class TestBruteForce:
    rule = BruteForceRule()

    def test_seven_failures_do_not_trigger(self) -> None:
        assert run(self.rule, failures(7, 10)) == []

    def test_eighth_failure_triggers_with_evidence(self) -> None:
        out = run(self.rule, failures(8, 10))
        assert len(out) == 1
        d = out[0]
        assert d.rule_id == "ST-R001"
        assert d.evidence_ids == tuple(f"e{i}" for i in range(8))
        assert d.explanation["thresholds"]["threshold"] == 8
        assert d.explanation["observed"]["failures"] == 8
        assert "8 failed authentication attempts" in d.rationale
        assert d.score.components[0].label.startswith("Rule base severity")

    def test_window_boundary_exactly_five_minutes_counts(self) -> None:
        # 8 failures spanning exactly 300s: inclusive window -> triggers.
        assert len(run(self.rule, failures(8, 300 / 7))) == 1

    def test_failures_spread_beyond_window_do_not_trigger(self) -> None:
        assert run(self.rule, failures(8, 301 / 7 + 0.01)) == []

    def test_suppression_emits_once_per_ten_minutes(self) -> None:
        out = run(self.rule, failures(30, 5))  # 30 failures in 150s
        assert len(out) == 1

    def test_retriggers_after_suppression_period(self) -> None:
        events = failures(8, 5) + failures(8, 5, start=700)
        assert len(run(self.rule, events)) == 2

    def test_keys_are_actor_and_ip(self) -> None:
        events = failures(4, 5) + failures(4, 5, start=20, ip="198.51.100.9")
        assert run(self.rule, events) == []

    def test_existing_trigger_in_context_suppresses_duplicate(self) -> None:
        events = failures(8, 5)
        first = run(self.rule, events)
        ctx = RuleContext()
        ctx.record("ST-R001", first[0].key, first[0].window_end)
        assert run(self.rule, events, ctx=ctx) == []

    def test_cadence_and_privileged_modifiers(self) -> None:
        out = run(self.rule, failures(8, 5, actor="admin.ops"))
        labels = {c.label for c in out[0].score.components}
        assert {"Privileged account", "Automated cadence"} <= labels
        assert out[0].score.total == 95
        assert out[0].score.severity == "critical"

    def test_threshold_is_configurable(self) -> None:
        assert len(run(self.rule, failures(3, 10), config={"threshold": 3})) == 1

    @pytest.mark.parametrize(
        "config", [{"threshold": 1}, {"threshold": "8"}, {"window_seconds": 5}, {"unknown": 1}, {"threshold": True}]
    )
    def test_invalid_config_rejected(self, config: dict) -> None:
        with pytest.raises(RuleConfigError):
            self.rule.validate_config(config)


# --- ST-R002 -----------------------------------------------------------------------------------
class TestSuspiciousSuccess:
    def _run(self, success_delay: float, same_ip: bool = True):  # type: ignore[no-untyped-def]
        events = failures(8, 5)
        trigger = 35.0
        events.append(ev(99, trigger + success_delay, "auth.success", ip="203.0.113.66" if same_ip else "192.0.2.5"))
        active = [
            ActiveRule(BruteForceRule(), BruteForceRule().default_config(), "high"),
            ActiveRule(SuspiciousSuccessRule(), SuspiciousSuccessRule().default_config(), "critical"),
        ]
        return [c for _, c in run_event_rules(active, events, RuleContext()) if c.rule_id == "ST-R002"]

    def test_success_at_120_seconds_triggers(self) -> None:
        out = self._run(120)
        assert len(out) == 1
        assert out[0].score.severity == "critical"
        assert out[0].related_fingerprints

    def test_success_after_121_seconds_does_not(self) -> None:
        assert self._run(121) == []

    def test_success_before_detection_does_not(self) -> None:
        assert self._run(-10) == []

    def test_same_ip_raises_confidence(self) -> None:
        assert self._run(30)[0].confidence > self._run(30, same_ip=False)[0].confidence


# --- ST-R003 -----------------------------------------------------------------------------------
class TestImpossibleTravel:
    rule = ImpossibleTravelRule()

    def logins(self, gap_minutes: float, a: dict, b: dict, demo: bool = True) -> list[RuleEvent]:
        return [
            ev(1, 0, "auth.success", data={"geo": a}, demo=demo),
            ev(2, gap_minutes * 60, "auth.success", data={"geo": b}, demo=demo),
        ]

    def test_haversine_known_distance(self) -> None:
        assert haversine_km(JHB["lat"], JHB["lon"], FRA["lat"], FRA["lon"]) == pytest.approx(8698, abs=15)

    def test_flags_speed_over_threshold(self) -> None:
        out = run(self.rule, self.logins(20, JHB, FRA))
        assert len(out) == 1
        assert out[0].explanation["observed"]["implied_speed_kmh"] > 900
        assert "simulated" in out[0].rationale

    def test_boundary_speed_at_threshold_not_flagged(self) -> None:
        distance = haversine_km(JHB["lat"], JHB["lon"], CPT["lat"], CPT["lon"])
        minutes_at_900 = distance / 900 * 60
        assert run(self.rule, self.logins(minutes_at_900 + 0.5, JHB, CPT)) == []
        assert len(run(self.rule, self.logins(minutes_at_900 - 0.5, JHB, CPT))) == 1

    def test_simultaneous_logins_far_apart_are_infinite_speed(self) -> None:
        out = run(self.rule, self.logins(0, JHB, FRA))
        assert out[0].explanation["observed"]["implied_speed_kmh"] is None
        assert "instantaneous" in out[0].rationale

    def test_synthetic_only_ignores_imported_events_by_default(self) -> None:
        assert run(self.rule, self.logins(20, JHB, FRA, demo=False)) == []
        assert len(run(self.rule, self.logins(20, JHB, FRA, demo=False), config={"synthetic_only": False})) == 1

    def test_missing_coordinates_are_not_inferred(self) -> None:
        events = [ev(1, 0, "auth.success", data={"geo": JHB}), ev(2, 60, "auth.success", data={})]
        assert run(self.rule, events) == []

    def test_short_distance_ignored(self) -> None:
        near = {"lat": JHB["lat"] + 0.1, "lon": JHB["lon"]}
        assert run(self.rule, self.logins(0, JHB, near)) == []


# --- ST-R004 -----------------------------------------------------------------------------------
class TestProcessBurst:
    rule = ProcessBurstRule()

    def burst(self, n: int, spacing: float = 1.0, name: str = "chrome.exe") -> list[RuleEvent]:
        return [
            ev(i, i * spacing, "process.start", asset="ws-lab-07", data={"process": {"name": name}}) for i in range(n)
        ]

    def test_thirty_starts_do_not_trigger(self) -> None:
        assert run(self.rule, self.burst(30)) == []

    def test_thirty_one_starts_within_sixty_seconds_trigger(self) -> None:
        out = run(self.rule, self.burst(31, spacing=1.9))
        assert len(out) == 1 and out[0].asset == "ws-lab-07"

    def test_thirty_one_starts_over_more_than_sixty_seconds_do_not(self) -> None:
        assert run(self.rule, self.burst(31, spacing=2.1)) == []

    def test_lolbins_raise_score(self) -> None:
        plain = run(self.rule, self.burst(31))[0]
        lol = run(self.rule, self.burst(31, name="C:\\Windows\\System32\\certutil.exe"))[0]
        assert lol.score.total > plain.score.total
        assert "certutil.exe" in lol.explanation["observed"]["lolbins"]


# --- ST-R005 (P1) ----------------------------------------------------------------------------------
def test_volume_anomaly_z_score() -> None:
    rule = VolumeAnomalyRule()
    cfg = rule.validate_config({"baseline_minutes": 10, "min_events": 20})
    flat = [MinuteBucket(T0 + timedelta(minutes=i), 10) for i in range(10)]
    spike = [MinuteBucket(T0 + timedelta(minutes=10), 200)]
    out = rule.evaluate_series(flat + spike, cfg, "low", RuleContext())
    assert len(out) == 1 and out[0].explanation["observed"]["z"] > 3
    normal = [MinuteBucket(T0 + timedelta(minutes=10), 12)]
    assert rule.evaluate_series(flat + normal, cfg, "low", RuleContext()) == []


def test_every_rule_describes_its_parameters() -> None:
    for rule in RULES.values():
        desc = rule.describe()
        assert desc["id"].startswith("ST-R") and desc["params"]
        assert rule.validate_config({}) == rule.default_config()
        assert all(math.isfinite(float(p["default"])) for p in desc["params"])


# --- ordering determinism ------------------------------------------------------------------------
def test_tied_timestamps_order_by_content_fingerprint_not_random_id() -> None:
    """Stored event IDs are random UUIDs, so ties at one timestamp must be broken by the
    content-derived fingerprint. Otherwise identical input could produce different detections.
    """

    def login(fp: str, event_id: str, seconds: float, geo: dict) -> RuleEvent:
        return RuleEvent(
            id=event_id,
            event_time=T0 + timedelta(seconds=seconds),
            kind="auth.success",
            actor="liam.chen",
            asset="vpn-gw-01",
            ip="203.0.113.66",
            data={"geo": geo},
            is_demo=True,
            fingerprint=fp,
        )

    spec = [("fp-a", 0, JHB), ("fp-b", 0, JHB), ("fp-c", 600, FRA), ("fp-d", 600, FRA)]
    picks = set()
    for ids in (["1", "2", "3", "4"], ["4", "3", "2", "1"], ["2", "1", "4", "3"]):
        events = [login(fp, i, s, g) for (fp, s, g), i in zip(spec, ids, strict=True)]
        fp_of = {e.id: e.fingerprint for e in events}
        out = run(ImpossibleTravelRule(), events)
        assert len(out) == 1
        picks.add(tuple(fp_of[i] for i in out[0].evidence_ids))
    assert picks == {("fp-b", "fp-c")}

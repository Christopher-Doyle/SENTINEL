"""Risk scoring (rule 05), incident state machine (ST-F07) and correlation predicate (ST-F05)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sentinel_detector.lifecycle import (
    IncidentSpan,
    TransitionError,
    allowed_transitions,
    check_transition,
    correlates,
    mask_identifier,
    mask_ip,
)
from sentinel_detector.scoring import ScoreComponent, combine_incident_score, compute_score, severity_for_score


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (0, "low"),
        (39, "low"),
        (40, "medium"),
        (69, "medium"),
        (70, "high"),
        (89, "high"),
        (90, "critical"),
        (100, "critical"),
    ],
)
def test_severity_bands(score: int, severity: str) -> None:
    assert severity_for_score(score) == severity


def test_score_components_and_cap() -> None:
    s = compute_score("critical", [ScoreComponent("a", 15, "r"), ScoreComponent("b", 10, "r")])
    assert s.total == 100 and "capped" in s.severity_reason
    assert [c.points for c in s.components] == [90, 15, 10]
    assert s.to_dict()["disclaimer"]


def test_configured_base_severity_is_a_floor() -> None:
    s = compute_score("high", [ScoreComponent("neg", -50, "r")])
    assert s.total == 20 and s.severity == "high"
    assert "base severity" in s.severity_reason


def test_incident_score_rewards_correlated_rules() -> None:
    s = combine_incident_score([("ST-R001", 80, "high"), ("ST-R002", 95, "critical"), ("ST-R003", 65, "medium")])
    assert s.total == 100 and s.severity == "critical"
    single = combine_incident_score([("ST-R001", 70, "high")])
    assert single.total == 70 and len(single.components) == 1


VALID = [
    ("open", "acknowledged"),
    ("acknowledged", "investigating"),
    ("investigating", "resolved"),
    ("resolved", "reopened"),
    ("reopened", "investigating"),
]


@pytest.mark.parametrize(("a", "b"), VALID)
def test_valid_transitions(a: str, b: str) -> None:
    check_transition(a, b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("open", "resolved"),
        ("open", "investigating"),
        ("resolved", "open"),
        ("acknowledged", "resolved"),
        ("open", "open"),
        ("open", "deleted"),
    ],
)
def test_invalid_transitions(a: str, b: str) -> None:
    with pytest.raises(TransitionError):
        check_transition(a, b)


def test_allowed_transitions_listing() -> None:
    assert allowed_transitions("open") == ["acknowledged"]
    assert allowed_transitions("resolved") == ["reopened"]


T = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
SPAN = IncidentSpan(T, T + timedelta(minutes=5), frozenset({"liam.chen"}), frozenset({"vpn-gw-01"}), "open")


def test_correlates_by_actor_or_asset_within_window() -> None:
    assert correlates(SPAN, "liam.chen", None, T + timedelta(minutes=10), T + timedelta(minutes=11))
    assert correlates(SPAN, None, "vpn-gw-01", T + timedelta(minutes=30), T + timedelta(minutes=34))
    assert not correlates(SPAN, "someone.else", "ws-1", T, T)
    assert not correlates(SPAN, "liam.chen", None, T + timedelta(minutes=36), T + timedelta(minutes=40))


def test_resolved_incidents_do_not_absorb_new_detections() -> None:
    resolved = IncidentSpan(SPAN.first_seen, SPAN.last_seen, SPAN.actors, SPAN.assets, "resolved")
    assert not correlates(resolved, "liam.chen", None, T, T)


def test_masking_is_stable_and_hides_identifiers() -> None:
    assert mask_identifier("liam.chen") == mask_identifier("liam.chen")
    assert "liam.chen" not in (mask_identifier("liam.chen") or "")
    assert mask_ip("203.0.113.66") == "203.0.113.x"
    assert mask_ip("2001:db8::1") == "2001:db8::/48"
    assert mask_identifier(None) is None

"""Golden replay (spec section 10): fixed-seed data produces exactly the specified detections."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sentinel_detector.envelope import RuleEvent
from sentinel_detector.lifecycle import IncidentSpan, correlates
from sentinel_detector.normalise import SourceContext, normalise_record
from sentinel_detector.rules import DEFAULT_ENABLED, RULES, ActiveRule, RuleContext, run_event_rules
from sentinel_detector.scoring import combine_incident_score
from sentinel_detector.synthetic import SCENARIOS, generate

GOLDEN = json.loads((Path(__file__).resolve().parents[1] / "golden" / "expected_detections.json").read_text())
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def detect(scenario: str, seed: int) -> tuple[list[RuleEvent], list[Any]]:
    ctx = SourceContext("synthetic", NOW)
    events = []
    for i, e in enumerate(generate(scenario, seed, NOW - timedelta(minutes=30))):
        ne = normalise_record(e.record, ctx, dedupe_key=e.dedupe_key)
        events.append(RuleEvent(f"e{i}", ne.event_time, ne.kind, ne.actor, ne.asset, ne.ip, ne.data, True))
    active = [
        ActiveRule(r, r.default_config(), r.default_severity) for r in RULES.values() if DEFAULT_ENABLED.get(r.id, True)
    ]
    return events, [c for _, c in run_event_rules(active, events, RuleContext())]


def group(cands: list[Any]) -> list[dict[str, Any]]:
    incidents: list[dict[str, Any]] = []
    for c in sorted(cands, key=lambda c: c.window_end):
        for inc in incidents:
            span = IncidentSpan(inc["first"], inc["last"], frozenset(inc["actors"]), frozenset(inc["assets"]), "open")
            if correlates(span, c.actor, c.asset, c.window_start, c.window_end):
                break
        else:
            inc = {"first": c.window_start, "last": c.window_end, "actors": set(), "assets": set(), "dets": []}
            incidents.append(inc)
        inc["dets"].append(c)
        inc["first"], inc["last"] = min(inc["first"], c.window_start), max(inc["last"], c.window_end)
        inc["actors"] |= {c.actor} - {None}
        inc["assets"] |= {c.asset} - {None}
    out = []
    for inc in incidents:
        score = combine_incident_score([(d.rule_id, d.score.total, d.score.severity) for d in inc["dets"]])
        out.append(
            {"rules": sorted(d.rule_id for d in inc["dets"]), "severity": score.severity, "risk_score": score.total}
        )
    return sorted(out, key=lambda i: -i["risk_score"])


def summarise(c: Any) -> dict[str, Any]:
    out = {
        "rule_id": c.rule_id,
        "actor": c.actor,
        "severity": c.score.severity,
        "score": c.score.total,
        "evidence": len(c.evidence_ids),
    }
    out["asset" if c.rule_id == "ST-R004" else "ip"] = c.asset if c.rule_id == "ST-R004" else c.ip
    return out


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_golden_detections_and_incidents(scenario: str) -> None:
    expected = GOLDEN["scenarios"][scenario]
    events, cands = detect(scenario, GOLDEN["seed"])
    if "events" in expected:
        assert len(events) == expected["events"]
    got = sorted((summarise(c) for c in cands), key=lambda d: (d["rule_id"], d["score"]))
    want = sorted(expected["detections"], key=lambda d: (d["rule_id"], d["score"]))
    assert got == want
    assert group(cands) == expected["incidents"]


@pytest.mark.parametrize("seed", [0, 1, 7, 1234, 999_999])
def test_attack_structure_is_seed_independent(seed: int) -> None:
    _, cands = detect("full-demo", seed)
    assert sorted((c.rule_id, c.actor or c.asset) for c in cands) == sorted(
        (d["rule_id"], d["actor"]) for d in GOLDEN["scenarios"]["full-demo"]["detections"]
    )


def test_generator_is_deterministic_and_uses_documentation_ips() -> None:
    a = generate("full-demo", 42, NOW)
    b = generate("full-demo", 42, NOW)
    assert [e.record for e in a] == [e.record for e in b]
    ips = {e.record["ip"] for e in a if e.record["ip"]}
    assert all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in ips)
    assert all(e.record["data"]["simulated"] is True for e in a)

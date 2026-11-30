"""Explainable risk scoring (spec algorithm rule 05).

A score is *always* returned together with the components that produced it,
so the UI and reports can show exactly why a finding received its severity.
Scores are heuristics for prioritisation - never proof of compromise.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
SEVERITY_BASE: dict[str, int] = {"low": 25, "medium": 50, "high": 70, "critical": 90}
# Inclusive lower bound of each severity band.
SEVERITY_BANDS: tuple[tuple[int, str], ...] = ((90, "critical"), (70, "high"), (40, "medium"), (0, "low"))
SCORE_DISCLAIMER = "Risk scores are transparent heuristics used to prioritise review. They are not proof of compromise."


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def severity_for_score(score: int) -> str:
    for lower, name in SEVERITY_BANDS:
        if score >= lower:
            return name
    return "low"


def band_description(severity: str) -> str:
    bounds = {"critical": "90-100", "high": "70-89", "medium": "40-69", "low": "0-39"}
    return bounds[severity]


@dataclass(frozen=True, slots=True)
class ScoreComponent:
    label: str
    points: int
    reason: str


@dataclass(frozen=True, slots=True)
class RiskScore:
    total: int
    severity: str
    severity_reason: str
    components: tuple[ScoreComponent, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "severity": self.severity,
            "severity_reason": self.severity_reason,
            "components": [asdict(c) for c in self.components],
            "disclaimer": SCORE_DISCLAIMER,
        }


def compute_score(base_severity: str, modifiers: list[ScoreComponent]) -> RiskScore:
    """Combine the rule's configured base severity with evidence modifiers.

    The final severity is the band the (capped) score falls into, but never
    lower than the operator-configured base severity of the rule.
    """
    if base_severity not in SEVERITY_BASE:
        raise ValueError(f"unknown severity {base_severity!r}")
    base = ScoreComponent(
        label=f"Rule base severity: {base_severity}",
        points=SEVERITY_BASE[base_severity],
        reason="Configured severity of the rule that matched.",
    )
    components = (base, *[m for m in modifiers if m.points != 0])
    raw_total = sum(c.points for c in components)
    total = max(0, min(100, raw_total))
    banded = severity_for_score(total)
    severity = banded if severity_rank(banded) >= severity_rank(base_severity) else base_severity
    capped = " (capped at 100)" if raw_total > 100 else ""
    reason = (
        f"Score {total}{capped} falls in the {severity} band ({band_description(severity)})."
        if severity == banded
        else f"Rule base severity {base_severity} applies (score {total} would be {banded})."
    )
    return RiskScore(total=total, severity=severity, severity_reason=reason, components=components)


def combine_incident_score(
    detection_scores: list[tuple[str, int, str]],
) -> RiskScore:
    """Incident score = strongest detection + 5 per additional distinct rule.

    ``detection_scores`` is a list of ``(rule_id, score, severity)`` tuples.
    """
    if not detection_scores:
        return RiskScore(total=0, severity="low", severity_reason="No detections.", components=())
    strongest = max(detection_scores, key=lambda d: (d[1], severity_rank(d[2])))
    rules = {d[0] for d in detection_scores}
    components = [
        ScoreComponent(
            label=f"Strongest detection ({strongest[0]})",
            points=strongest[1],
            reason="Highest individual detection score in this incident.",
        )
    ]
    if len(rules) > 1:
        components.append(
            ScoreComponent(
                label="Correlated rules",
                points=5 * (len(rules) - 1),
                reason=f"{len(rules)} distinct rules matched the same actor/asset in the window.",
            )
        )
    raw_total = sum(c.points for c in components)
    total = min(100, raw_total)
    banded = severity_for_score(total)
    max_det = max((d[2] for d in detection_scores), key=severity_rank)
    severity = banded if severity_rank(banded) >= severity_rank(max_det) else max_det
    reason = (
        f"Score {total} falls in the {severity} band ({band_description(severity)})."
        if severity == banded
        else f"Highest detection severity {max_det} applies (score {total} would be {banded})."
    )
    return RiskScore(total=total, severity=severity, severity_reason=reason, components=tuple(components))

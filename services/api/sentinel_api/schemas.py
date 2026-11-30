"""Typed API request/response contracts (spec section 07).

Request models use ``extra="forbid"`` so unexpected fields are rejected
rather than silently mass-assigned onto database rows.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel_detector.lifecycle import RESOLUTIONS, STATUSES
from sentinel_detector.synthetic import SCENARIOS

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "acknowledged", "investigating", "resolved", "reopened"]
Resolution = Literal["true_positive", "false_positive", "benign", "duplicate"]
Scenario = Literal["full-demo", "credential-attack", "process-burst", "baseline"]
assert set(STATUSES) == {"open", "acknowledged", "investigating", "resolved", "reopened"}
assert set(RESOLUTIONS) == {"true_positive", "false_positive", "benign", "duplicate"}
assert set(SCENARIOS) == {"full-demo", "credential-attack", "process-burst", "baseline"}

_ASSIGNEE = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- session ---------------------------------------------------------------
class LoginRequest(StrictModel):
    token: str = Field(min_length=1, max_length=512)


class SessionInfo(Out):
    authenticated: bool
    actor: str
    expires_at: datetime
    csrf_token: str | None = None


# --- replay ------------------------------------------------------------------
class ReplayStartRequest(StrictModel):
    scenario: Scenario = "full-demo"
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    speed: float = Field(default=2.0, ge=0.1, le=100.0)


class ReplayOut(Out):
    replay_id: uuid.UUID
    status: str
    scenario: str
    seed: int
    speed: float
    events_total: int
    events_emitted: int
    started_at: datetime
    finished_at: datetime | None = None
    error: str | None = None


class ScenarioOut(Out):
    id: str
    title: str
    description: str
    duration_minutes: int


class ReplayState(Out):
    current: ReplayOut | None
    recent: list[ReplayOut]
    scenarios: list[ScenarioOut]


# --- imports -----------------------------------------------------------------
class ImportAccepted(Out):
    import_job_id: uuid.UUID
    status: str


class LocalImportRequest(StrictModel):
    filename: str = Field(min_length=1, max_length=255)
    consent: bool

    @field_validator("consent")
    @classmethod
    def _must_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("explicit consent is required to import telemetry")
        return value


class ImportRejectOut(Out):
    line_no: int
    field: str
    reason: str
    excerpt: str


class ImportJobOut(Out):
    id: uuid.UUID
    source_id: uuid.UUID
    origin: str
    filename: str
    file_format: str
    size_bytes: int
    sha256: str
    status: str
    rows_total: int
    accepted: int
    duplicates: int
    rejected: int
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ImportJobDetail(ImportJobOut):
    rejects: list[ImportRejectOut]
    rejects_truncated: bool


class LocalFileOut(Out):
    filename: str
    size_bytes: int
    file_format: str


class SourceOut(Out):
    id: uuid.UUID
    kind: str
    label: str
    authorised: bool
    is_demo: bool
    created_at: datetime
    event_count: int


# --- events --------------------------------------------------------------------
class EventOut(Out):
    id: uuid.UUID
    source_id: uuid.UUID
    source_label: str
    is_demo: bool
    event_time: datetime
    received_at: datetime
    kind: str
    actor: str | None
    asset: str | None
    ip: str | None
    data: dict[str, Any]
    schema_version: str
    fingerprint: str
    raw_hash: str


class EventDetail(EventOut):
    raw: dict[str, Any]
    detection_ids: list[uuid.UUID]


class EventPage(Out):
    items: list[EventOut]
    next_cursor: str | None


# --- detections ----------------------------------------------------------------
class DetectionOut(Out):
    id: uuid.UUID
    rule_id: str
    rule_version: int
    rule_name: str
    severity: Severity
    score: int
    confidence: float
    title: str
    description: str
    explanation: dict[str, Any]
    score_breakdown: dict[str, Any]
    actor: str | None
    asset: str | None
    ip: str | None
    window_start: datetime
    window_end: datetime
    detected_at: datetime
    is_demo: bool
    evidence_count: int
    incident_id: uuid.UUID | None


class DetectionDetail(DetectionOut):
    evidence: list[EventOut]


class DetectionPage(Out):
    items: list[DetectionOut]
    total: int


# --- incidents -----------------------------------------------------------------
class IncidentSummary(Out):
    id: uuid.UUID
    title: str
    severity: Severity
    status: Status
    assignee: str | None
    resolution: str | None
    risk_score: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
    version: int
    is_demo: bool
    detection_count: int
    event_count: int
    rule_ids: list[str]
    actors: list[str]
    assets: list[str]


class IncidentPage(Out):
    items: list[IncidentSummary]
    total: int
    limit: int
    offset: int


class IncidentActionOut(Out):
    id: uuid.UUID
    actor: str
    action: str
    from_status: str | None
    to_status: str | None
    note: str | None
    details: dict[str, Any]
    created_at: datetime


class TimelineEntry(Out):
    at: datetime
    type: Literal["event", "detection", "action"]
    title: str
    detail: str | None = None
    ref_id: uuid.UUID
    severity: str | None = None
    is_evidence: bool = False


class IncidentDetail(IncidentSummary):
    score_breakdown: dict[str, Any]
    detections: list[DetectionDetail]
    actions: list[IncidentActionOut]
    timeline: list[TimelineEntry]
    allowed_transitions: list[str]
    ips: list[str]


class IncidentPatch(StrictModel):
    version: int = Field(ge=1)
    status: Status | None = None
    assignee: str | None = Field(default=None, max_length=256)
    note: str | None = Field(default=None, max_length=4000)
    resolution: Resolution | None = None

    @field_validator("assignee")
    @classmethod
    def _assignee(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalised = unicodedata.normalize("NFKC", value).strip().casefold()
        if normalised == "":
            return None
        if not _ASSIGNEE.fullmatch(normalised):
            raise ValueError("assignee must be 1-64 characters: letters, digits, '.', '_', '@' or '-'")
        return normalised

    @field_validator("note")
    @classmethod
    def _note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = "".join(ch for ch in value if ch in "\n\t" or unicodedata.category(ch)[0] != "C").strip()
        return cleaned or None


# --- rules -----------------------------------------------------------------------
class RuleParamOut(Out):
    name: str
    kind: str
    default: int | float | bool
    minimum: float | None
    maximum: float | None
    unit: str
    description: str


class RuleRevisionOut(Out):
    version: int
    enabled: bool
    severity: str
    config: dict[str, Any]
    changed_by: str
    note: str | None
    created_at: datetime


class RuleOut(Out):
    id: str
    name: str
    description: str
    version: int
    enabled: bool
    severity: Severity
    default_severity: Severity
    config: dict[str, Any]
    params: list[RuleParamOut]
    attack_reference: str
    entity: str
    updated_at: datetime
    detection_count: int


class RuleDetail(RuleOut):
    revisions: list[RuleRevisionOut]


class RuleUpdate(StrictModel):
    version: int = Field(ge=1)
    enabled: bool | None = None
    severity: Severity | None = None
    config: dict[str, int | float | bool] | None = None
    note: str | None = Field(default=None, max_length=500)


class DryRunRequest(StrictModel):
    config: dict[str, int | float | bool] | None = None
    severity: Severity | None = None
    sample: Literal["recent", "scenario"] = "scenario"
    scenario: Scenario = "full-demo"
    seed: int = Field(default=42, ge=0, le=2**31 - 1)


class DryRunDetection(Out):
    title: str
    rationale: str
    severity: str
    score: int
    evidence_count: int
    window_start: datetime
    window_end: datetime


class DryRunResult(Out):
    rule_id: str
    sample: str
    events_evaluated: int
    detections: list[DryRunDetection]
    note: str


# --- data management -------------------------------------------------------------
class PurgeRequest(StrictModel):
    scope: Literal["demo", "imported", "all"]
    confirm: str = Field(max_length=64)


class PurgeResult(Out):
    scope: str
    events_deleted: int
    detections_deleted: int
    incidents_deleted: int
    sources_deleted: int


class AuditOut(Out):
    id: uuid.UUID
    created_at: datetime
    actor: str
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]
    correlation_id: str | None


class AuditPage(Out):
    items: list[AuditOut]
    total: int

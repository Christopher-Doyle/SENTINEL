"""SQLAlchemy ORM models (spec section 06 logical schema, plus operational tables).

The schema itself is owned by Alembic migrations; the application never
creates or drops tables on startup.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


UUIDPK = UUID(as_uuid=True)
TS = DateTime(timezone=True)


class Source(Base):
    __tablename__ = "source"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    kind: Mapped[str] = mapped_column(String(32))  # synthetic | file_import
    label: Mapped[str] = mapped_column(String(200))
    authorised: Mapped[bool] = mapped_column(Boolean, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    __table_args__ = (CheckConstraint("kind in ('synthetic','file_import')", name="ck_source_kind"),)


class ImportJob(Base):
    __tablename__ = "import_job"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source.id", ondelete="CASCADE"), index=True)
    origin: Mapped[str] = mapped_column(String(16))  # upload | local
    filename: Mapped[str] = mapped_column(String(255))
    file_format: Mapped[str] = mapped_column(String(8))  # jsonl | csv
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    rows_total: Mapped[int] = mapped_column(Integer, default=0)
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    duplicates: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)


class ImportReject(Base):
    __tablename__ = "import_reject"
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    import_job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("import_job.id", ondelete="CASCADE"), index=True)
    line_no: Mapped[int] = mapped_column(Integer)
    field: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(300))
    excerpt: Mapped[str] = mapped_column(String(300))


class ReplayRun(Base):
    __tablename__ = "replay_run"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source.id", ondelete="CASCADE"), index=True)
    scenario: Mapped[str] = mapped_column(String(32))
    seed: Mapped[int] = mapped_column(BigInteger)
    speed: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default="running")
    events_total: Mapped[int] = mapped_column(Integer, default=0)
    events_emitted: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    error: Mapped[str | None] = mapped_column(String(500))


class Event(Base):
    __tablename__ = "event"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source.id", ondelete="CASCADE"), index=True)
    event_time: Mapped[datetime] = mapped_column(TS)
    received_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    kind: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str | None] = mapped_column(String(128))
    asset: Mapped[str | None] = mapped_column(String(128))
    ip: Mapped[str | None] = mapped_column(String(45))
    data_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    raw_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    raw_hash: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    schema_version: Mapped[str] = mapped_column(String(8), default="1.0")
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (
        Index("ix_event_time_id", "event_time", "id"),
        Index("ix_event_kind_time", "kind", "event_time"),
        Index("ix_event_actor_time", "actor", "event_time"),
        Index("ix_event_asset_time", "asset", "event_time"),
        Index("ix_event_ip", "ip"),
        Index("ix_event_received", "received_at"),
    )


class Rule(Base):
    __tablename__ = "rule"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    name: Mapped[str] = mapped_column(String(120))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    severity: Mapped[str] = mapped_column(String(16))
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())


class RuleRevision(Base):
    __tablename__ = "rule_revision"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    rule_id: Mapped[str] = mapped_column(ForeignKey("rule.id", ondelete="CASCADE"))
    version: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean)
    severity: Mapped[str] = mapped_column(String(16))
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONB)
    changed_by: Mapped[str] = mapped_column(String(64))
    note: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    __table_args__ = (UniqueConstraint("rule_id", "version", name="uq_rule_revision_version"),)


class Detection(Base):
    __tablename__ = "detection"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    rule_id: Mapped[str] = mapped_column(ForeignKey("rule.id"))
    rule_version: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(16))
    score: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    explanation_json: Mapped[dict[str, Any]] = mapped_column(JSONB)
    score_json: Mapped[dict[str, Any]] = mapped_column(JSONB)
    entity_key: Mapped[str] = mapped_column(String(300))
    actor: Mapped[str | None] = mapped_column(String(128))
    asset: Mapped[str | None] = mapped_column(String(128))
    ip: Mapped[str | None] = mapped_column(String(45))
    window_start: Mapped[datetime] = mapped_column(TS)
    window_end: Mapped[datetime] = mapped_column(TS)
    detected_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (
        Index("ix_detection_rule_key_end", "rule_id", "entity_key", "window_end"),
        Index("ix_detection_actor", "actor"),
        Index("ix_detection_asset", "asset"),
        Index("ix_detection_detected_at", "detected_at"),
        CheckConstraint("score between 0 and 100", name="ck_detection_score"),
    )


class DetectionEvent(Base):
    __tablename__ = "detection_event"
    detection_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection.id", ondelete="CASCADE"), primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("event.id", ondelete="RESTRICT"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_detection_event_event", "event_id"),)


class Incident(Base):
    __tablename__ = "incident"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="open")
    assignee: Mapped[str | None] = mapped_column(String(64))
    resolution: Mapped[str | None] = mapped_column(String(32))
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    score_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    first_seen: Mapped[datetime] = mapped_column(TS)
    last_seen: Mapped[datetime] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (
        Index("ix_incident_status_severity", "status", "severity"),
        Index("ix_incident_last_seen", "last_seen"),
        CheckConstraint(
            "status in ('open','acknowledged','investigating','resolved','reopened')", name="ck_incident_status"
        ),
        CheckConstraint("severity in ('low','medium','high','critical')", name="ck_incident_severity"),
    )


class IncidentDetection(Base):
    __tablename__ = "incident_detection"
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incident.id", ondelete="CASCADE"), primary_key=True)
    detection_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("detection.id", ondelete="CASCADE"), primary_key=True, unique=True
    )


class IncidentAction(Base):
    """Append-only incident audit trail (UPDATE is blocked by a DB trigger)."""

    __tablename__ = "incident_action"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incident.id", ondelete="CASCADE"), index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32))
    from_status: Mapped[str | None] = mapped_column(String(16))
    to_status: Mapped[str | None] = mapped_column(String(16))
    note: Mapped[str | None] = mapped_column(Text)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    correlation_id: Mapped[str | None] = mapped_column(String(64))


class AuditLog(Base):
    """System-wide append-only audit log (UPDATE/DELETE blocked by trigger)."""

    __tablename__ = "audit_log"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    details_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    correlation_id: Mapped[str | None] = mapped_column(String(64))


class AnalystSession(Base):
    __tablename__ = "analyst_session"
    id: Mapped[uuid.UUID] = mapped_column(UUIDPK, primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(TS, index=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class StreamEvent(Base):
    __tablename__ = "stream_event"
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    type: Mapped[str] = mapped_column(String(48))
    occurred_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    resource_id: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

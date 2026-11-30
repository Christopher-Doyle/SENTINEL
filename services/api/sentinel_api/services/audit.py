"""Audit log and live-stream outbox helpers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from sentinel_api.models import AuditLog, StreamEvent
from sentinel_api.observability import current_correlation_id

STREAM_RETENTION = timedelta(hours=1)
STREAM_MAX_ROWS = 5000


def rowcount(result: object) -> int:
    """Rows affected by an UPDATE/DELETE (typed accessor for the cursor result)."""
    return int(getattr(result, "rowcount", 0) or 0)


def audit(
    db: Session,
    action: str,
    *,
    actor: str = "owner",
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append a security-relevant record. Never pass raw secrets in ``details``."""
    db.add(
        AuditLog(
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details_json=details or {},
            correlation_id=current_correlation_id(),
        )
    )


def publish(db: Session, type_: str, resource_id: str | None, payload: dict[str, Any]) -> None:
    """Write a stream notification in the caller's transaction (outbox pattern).

    The SSE endpoint only ever sees committed rows, so a notification can
    never announce state that was rolled back.
    """
    db.add(StreamEvent(type=type_, resource_id=resource_id, payload=payload))


def stream_bounds(db: Session) -> tuple[int, int]:
    row = db.execute(select(func.min(StreamEvent.id), func.max(StreamEvent.id))).one()
    return int(row[0] or 0), int(row[1] or 0)


def stream_since(db: Session, cursor: int, limit: int = 100) -> list[StreamEvent]:
    return list(db.scalars(select(StreamEvent).where(StreamEvent.id > cursor).order_by(StreamEvent.id).limit(limit)))


def prune_stream(db: Session) -> int:
    cutoff = datetime.now(UTC) - STREAM_RETENTION
    deleted = rowcount(db.execute(delete(StreamEvent).where(StreamEvent.occurred_at < cutoff)))
    _, max_id = stream_bounds(db)
    if max_id > STREAM_MAX_ROWS:
        deleted += rowcount(db.execute(delete(StreamEvent).where(StreamEvent.id <= max_id - STREAM_MAX_ROWS)))
    return deleted

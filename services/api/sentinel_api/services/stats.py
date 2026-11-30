"""Dashboard aggregates. Every number is computed from stored data at request time."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, literal, select
from sqlalchemy.orm import Session

from sentinel_api.models import Detection, Event, ImportJob, Incident
from sentinel_api.services.queries import _incident_aggregates, incident_summary
from sentinel_detector.lifecycle import ACTIVE_STATUSES
from sentinel_detector.rules import RULES
from sentinel_detector.scoring import SEVERITIES

RANGES: dict[str, tuple[timedelta, timedelta]] = {
    "1h": (timedelta(hours=1), timedelta(minutes=1)),
    "24h": (timedelta(hours=24), timedelta(minutes=30)),
    "7d": (timedelta(days=7), timedelta(hours=6)),
}


def rows_to_dict(rows: Any) -> dict[Any, Any]:
    return {row[0]: row[1] for row in rows}


def _bucket_series(
    db: Session,
    column: Any,
    start: datetime,
    step: timedelta,
    count: int,
    extra_group: Any | None = None,
    where: list[Any] | None = None,
) -> list[tuple[datetime, Any, int]]:
    bucket = func.date_bin(literal(step), column, literal(start))
    cols = [bucket] + ([extra_group] if extra_group is not None else [])
    stmt = select(*cols, func.count()).where(column >= start, column < start + step * count, *(where or []))
    stmt = stmt.group_by(*cols)
    out = []
    for row in db.execute(stmt):
        if extra_group is not None:
            out.append((row[0], row[1], int(row[2])))
        else:
            out.append((row[0], None, int(row[1])))
    return out


def overview(db: Session, range_key: str, runtime_info: dict[str, Any]) -> dict[str, Any]:
    span, step = RANGES[range_key]
    now = datetime.now(UTC)
    count = int(span / step)
    start = (now - span).replace(second=0, microsecond=0)
    # Align the bucket origin so the final bucket ends at "now".
    start = now - step * count

    events_total = db.scalar(select(func.count()).select_from(Event)) or 0
    events_demo = db.scalar(select(func.count()).select_from(Event).where(Event.is_demo.is_(True))) or 0
    latest_event = db.scalar(select(func.max(Event.event_time)))

    event_buckets = {b: c for b, _, c in _bucket_series(db, Event.event_time, start, step, count)}
    det_rows = _bucket_series(db, Detection.window_end, start, step, count, extra_group=Detection.severity)
    det_buckets: dict[datetime, dict[str, int]] = {}
    for b, sev, c in det_rows:
        det_buckets.setdefault(b, {})[sev] = c
    series = []
    for i in range(count):
        b = start + step * i
        entry: dict[str, Any] = {"bucket_start": b, "events": event_buckets.get(b, 0)}
        for sev in SEVERITIES:
            entry[sev] = det_buckets.get(b, {}).get(sev, 0)
        series.append(entry)

    active_by_sev = rows_to_dict(
        db.execute(
            select(Incident.severity, func.count())
            .where(Incident.status.in_(ACTIVE_STATUSES))
            .group_by(Incident.severity)
        ).all()
    )
    by_status = rows_to_dict(db.execute(select(Incident.status, func.count()).group_by(Incident.status)).all())
    det_by_sev = rows_to_dict(db.execute(select(Detection.severity, func.count()).group_by(Detection.severity)).all())
    det_by_rule = rows_to_dict(db.execute(select(Detection.rule_id, func.count()).group_by(Detection.rule_id)).all())
    events_in_range = sum(event_buckets.values())
    events_last_hour = (
        db.scalar(select(func.count()).select_from(Event).where(Event.received_at >= now - timedelta(hours=1))) or 0
    )

    recent = list(db.scalars(select(Incident).order_by(Incident.last_seen.desc()).limit(6)))
    agg = _incident_aggregates(db, [r.id for r in recent])
    recent_dets = db.execute(
        select(
            Detection.id,
            Detection.rule_id,
            Detection.title,
            Detection.severity,
            Detection.score,
            Detection.window_end,
            Detection.is_demo,
        )
        .order_by(Detection.detected_at.desc(), Detection.window_end.desc())
        .limit(8)
    ).all()
    imports = db.execute(
        select(
            ImportJob.id,
            ImportJob.filename,
            ImportJob.status,
            ImportJob.accepted,
            ImportJob.rejected,
            ImportJob.duplicates,
            ImportJob.created_at,
        )
        .order_by(ImportJob.created_at.desc())
        .limit(3)
    ).all()
    rejected_total = db.scalar(select(func.coalesce(func.sum(ImportJob.rejected), 0))) or 0

    return {
        "generated_at": now,
        "range": range_key,
        "bucket_seconds": int(step.total_seconds()),
        "totals": {
            "events": int(events_total),
            "events_demo": int(events_demo),
            "events_imported": int(events_total - events_demo),
            "events_in_range": int(events_in_range),
            "events_received_last_hour": int(events_last_hour),
            "detections": int(sum(det_by_sev.values())),
            "active_incidents": int(sum(active_by_sev.values())),
            "critical_high_active": int(active_by_sev.get("critical", 0) + active_by_sev.get("high", 0)),
            "latest_event_time": latest_event,
        },
        "active_incidents_by_severity": {s: int(active_by_sev.get(s, 0)) for s in SEVERITIES},
        "incidents_by_status": {s: int(v) for s, v in by_status.items()},
        "detections_by_severity": {s: int(det_by_sev.get(s, 0)) for s in SEVERITIES},
        "detections_by_rule": [
            {"rule_id": rid, "rule_name": RULES[rid].name if rid in RULES else rid, "count": int(c)}
            for rid, c in sorted(det_by_rule.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "series": series,
        "recent_incidents": [incident_summary(r, agg[r.id]) for r in recent],
        "recent_detections": [
            {
                "id": d.id,
                "rule_id": d.rule_id,
                "title": d.title,
                "severity": d.severity,
                "score": d.score,
                "window_end": d.window_end,
                "is_demo": d.is_demo,
            }
            for d in recent_dets
        ],
        "ingestion": {
            **runtime_info,
            "rejected_rows_total": int(rejected_total),
            "recent_imports": [
                {
                    "id": i.id,
                    "filename": i.filename,
                    "status": i.status,
                    "accepted": i.accepted,
                    "rejected": i.rejected,
                    "duplicates": i.duplicates,
                    "created_at": i.created_at,
                }
                for i in imports
            ],
        },
    }

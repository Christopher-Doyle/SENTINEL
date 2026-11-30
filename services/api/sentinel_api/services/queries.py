"""Read-side queries and serialisation shared by the API routers."""

from __future__ import annotations

import base64
import json
import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import Select, and_, case, func, or_, select
from sqlalchemy.orm import Session

from sentinel_api.errors import DomainError, not_found
from sentinel_api.models import (
    Detection,
    DetectionEvent,
    Event,
    Incident,
    IncidentAction,
    IncidentDetection,
    Source,
)
from sentinel_detector.lifecycle import allowed_transitions
from sentinel_detector.rules import RULES

# --- events ---------------------------------------------------------------------------


def rows_to_dict(rows: Any) -> dict[Any, Any]:
    return {row[0]: row[1] for row in rows}


def encode_cursor(event_time: datetime, event_id: uuid.UUID) -> str:
    raw = json.dumps([event_time.isoformat(), str(event_id)]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        if len(cursor) > 200:
            raise ValueError("too long")
        padded = cursor + "=" * (-len(cursor) % 4)
        when, ident = json.loads(base64.urlsafe_b64decode(padded.encode()))
        return datetime.fromisoformat(when), uuid.UUID(ident)
    except Exception as exc:
        raise DomainError(
            400, "Invalid pagination cursor.", fields=[{"field": "cursor", "message": "invalid"}]
        ) from exc


def event_out(event: Event, source_label: str) -> dict[str, Any]:
    return {
        "id": event.id,
        "source_id": event.source_id,
        "source_label": source_label,
        "is_demo": event.is_demo,
        "event_time": event.event_time,
        "received_at": event.received_at,
        "kind": event.kind,
        "actor": event.actor,
        "asset": event.asset,
        "ip": event.ip,
        "data": event.data_json,
        "schema_version": event.schema_version,
        "fingerprint": event.fingerprint,
        "raw_hash": event.raw_hash,
    }


def list_events(
    db: Session,
    *,
    limit: int,
    cursor: str | None,
    kind: str | None,
    actor: str | None,
    asset: str | None,
    ip: str | None,
    source_id: uuid.UUID | None,
    origin: str | None,
    since: datetime | None,
    until: datetime | None,
    q: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    stmt: Select[Any] = select(Event, Source.label).join(Source, Source.id == Event.source_id)
    if kind:
        stmt = stmt.where(Event.kind == kind)
    if actor:
        stmt = stmt.where(Event.actor == actor.strip().casefold())
    if asset:
        stmt = stmt.where(Event.asset == asset.strip().casefold())
    if ip:
        stmt = stmt.where(Event.ip == ip.strip())
    if source_id:
        stmt = stmt.where(Event.source_id == source_id)
    if origin == "demo":
        stmt = stmt.where(Event.is_demo.is_(True))
    elif origin == "imported":
        stmt = stmt.where(Event.is_demo.is_(False))
    if since:
        stmt = stmt.where(Event.event_time >= since)
    if until:
        stmt = stmt.where(Event.event_time <= until)
    if q:
        # Parameterised prefix/substring match on indexed identity columns only.
        like = "%" + q.strip().casefold().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                Event.actor.like(like, escape="\\"),
                Event.asset.like(like, escape="\\"),
                Event.ip.like(like, escape="\\"),
            )
        )
    if cursor:
        c_time, c_id = decode_cursor(cursor)
        stmt = stmt.where(or_(Event.event_time < c_time, and_(Event.event_time == c_time, Event.id < c_id)))
    rows = db.execute(stmt.order_by(Event.event_time.desc(), Event.id.desc()).limit(limit + 1)).all()
    items = [event_out(ev, label) for ev, label in rows[:limit]]
    next_cursor = encode_cursor(rows[limit - 1][0].event_time, rows[limit - 1][0].id) if len(rows) > limit else None
    return items, next_cursor


def get_event(db: Session, event_id: uuid.UUID) -> dict[str, Any]:
    row = db.execute(select(Event, Source.label).join(Source).where(Event.id == event_id)).first()
    if row is None:
        raise not_found("Event")
    ev, label = row
    out = event_out(ev, label)
    out["raw"] = ev.raw_json
    out["detection_ids"] = list(db.scalars(select(DetectionEvent.detection_id).where(DetectionEvent.event_id == ev.id)))
    return out


# --- detections ---------------------------------------------------------------------


def detection_out(det: Detection, evidence_count: int, incident_id: uuid.UUID | None) -> dict[str, Any]:
    rule = RULES.get(det.rule_id)
    return {
        "id": det.id,
        "rule_id": det.rule_id,
        "rule_version": det.rule_version,
        "rule_name": rule.name if rule else det.rule_id,
        "severity": det.severity,
        "score": det.score,
        "confidence": det.confidence,
        "title": det.title,
        "description": det.description,
        "explanation": det.explanation_json,
        "score_breakdown": det.score_json,
        "actor": det.actor,
        "asset": det.asset,
        "ip": det.ip,
        "window_start": det.window_start,
        "window_end": det.window_end,
        "detected_at": det.detected_at,
        "is_demo": det.is_demo,
        "evidence_count": evidence_count,
        "incident_id": incident_id,
    }


def _evidence_counts(db: Session, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not ids:
        return {}
    return rows_to_dict(
        db.execute(
            select(DetectionEvent.detection_id, func.count())
            .where(DetectionEvent.detection_id.in_(ids))
            .group_by(DetectionEvent.detection_id)
        ).all()
    )


def _incident_links(db: Session, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    if not ids:
        return {}
    return rows_to_dict(
        db.execute(
            select(IncidentDetection.detection_id, IncidentDetection.incident_id).where(
                IncidentDetection.detection_id.in_(ids)
            )
        ).all()
    )


def list_detections(
    db: Session, *, limit: int, offset: int, rule_id: str | None, severity: str | None
) -> tuple[list[dict[str, Any]], int]:
    stmt = select(Detection)
    count = select(func.count()).select_from(Detection)
    if rule_id:
        stmt, count = stmt.where(Detection.rule_id == rule_id), count.where(Detection.rule_id == rule_id)
    if severity:
        stmt, count = stmt.where(Detection.severity == severity), count.where(Detection.severity == severity)
    rows = list(db.scalars(stmt.order_by(Detection.window_end.desc(), Detection.id).limit(limit).offset(offset)))
    ids = [r.id for r in rows]
    counts, links = _evidence_counts(db, ids), _incident_links(db, ids)
    return [detection_out(r, counts.get(r.id, 0), links.get(r.id)) for r in rows], int(db.scalar(count) or 0)


def evidence_for(db: Session, detection_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, list[dict[str, Any]]]:
    out: dict[uuid.UUID, list[dict[str, Any]]] = defaultdict(list)
    if not detection_ids:
        return out
    rows = db.execute(
        select(DetectionEvent.detection_id, Event, Source.label)
        .join(Event, Event.id == DetectionEvent.event_id)
        .join(Source, Source.id == Event.source_id)
        .where(DetectionEvent.detection_id.in_(detection_ids))
        .order_by(DetectionEvent.detection_id, Event.event_time, DetectionEvent.position)
    ).all()
    for det_id, ev, label in rows:
        out[det_id].append(event_out(ev, label))
    return out


def get_detection(db: Session, detection_id: uuid.UUID) -> dict[str, Any]:
    det = db.get(Detection, detection_id)
    if det is None:
        raise not_found("Detection")
    evidence = evidence_for(db, [det.id])[det.id]
    out = detection_out(det, len(evidence), _incident_links(db, [det.id]).get(det.id))
    out["evidence"] = evidence
    return out


# --- incidents ------------------------------------------------------------------------


def _incident_aggregates(db: Session, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
    agg: dict[uuid.UUID, dict[str, Any]] = {
        i: {"detection_count": 0, "event_count": 0, "rule_ids": set(), "actors": set(), "assets": set(), "ips": set()}
        for i in ids
    }
    if not ids:
        return agg
    for inc_id, n_events in db.execute(
        select(IncidentDetection.incident_id, func.count(func.distinct(DetectionEvent.event_id)))
        .join(DetectionEvent, DetectionEvent.detection_id == IncidentDetection.detection_id)
        .where(IncidentDetection.incident_id.in_(ids))
        .group_by(IncidentDetection.incident_id)
    ):
        agg[inc_id]["event_count"] = int(n_events)
    for inc_id, rule_id, actor, asset, ip in db.execute(
        select(IncidentDetection.incident_id, Detection.rule_id, Detection.actor, Detection.asset, Detection.ip)
        .join(Detection, Detection.id == IncidentDetection.detection_id)
        .where(IncidentDetection.incident_id.in_(ids))
    ):
        a = agg[inc_id]
        a["detection_count"] += 1
        a["rule_ids"].add(rule_id)
        for key, value in (("actors", actor), ("assets", asset), ("ips", ip)):
            if value:
                a[key].add(value)
    return agg


def incident_summary(inc: Incident, agg: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": inc.id,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "assignee": inc.assignee,
        "resolution": inc.resolution,
        "risk_score": inc.risk_score,
        "first_seen": inc.first_seen,
        "last_seen": inc.last_seen,
        "created_at": inc.created_at,
        "updated_at": inc.updated_at,
        "version": inc.version,
        "is_demo": inc.is_demo,
        "detection_count": agg["detection_count"],
        "event_count": agg["event_count"],
        "rule_ids": sorted(agg["rule_ids"]),
        "actors": sorted(agg["actors"]),
        "assets": sorted(agg["assets"]),
    }


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def list_incidents(
    db: Session,
    *,
    limit: int,
    offset: int,
    statuses: Sequence[str] | None,
    severities: Sequence[str] | None,
    assignee: str | None,
    q: str | None,
    origin: str | None,
    since: datetime | None,
    until: datetime | None,
    sort: str,
) -> tuple[list[dict[str, Any]], int]:
    conditions: list[Any] = []
    if statuses:
        conditions.append(Incident.status.in_(statuses))
    if severities:
        conditions.append(Incident.severity.in_(severities))
    if assignee:
        conditions.append(Incident.assignee == assignee.strip().casefold())
    if origin == "demo":
        conditions.append(Incident.is_demo.is_(True))
    elif origin == "imported":
        conditions.append(Incident.is_demo.is_(False))
    if since:
        conditions.append(Incident.last_seen >= since)
    if until:
        conditions.append(Incident.first_seen <= until)
    if q:
        like = "%" + q.strip().casefold().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        matching = (
            select(IncidentDetection.incident_id)
            .join(Detection, Detection.id == IncidentDetection.detection_id)
            .where(
                or_(
                    Detection.actor.like(like, escape="\\"),
                    Detection.asset.like(like, escape="\\"),
                    Detection.ip.like(like, escape="\\"),
                )
            )
        )
        conditions.append(or_(func.lower(Incident.title).like(like, escape="\\"), Incident.id.in_(matching)))
    severity_rank = case(SEVERITY_ORDER, value=Incident.severity, else_=0)
    order = {
        "severity": (severity_rank.desc(), Incident.last_seen.desc(), Incident.id),
        "recent": (Incident.last_seen.desc(), Incident.id),
        "risk": (Incident.risk_score.desc(), Incident.last_seen.desc(), Incident.id),
    }[sort]
    rows = list(db.scalars(select(Incident).where(*conditions).order_by(*order).limit(limit).offset(offset)))
    total = int(db.scalar(select(func.count()).select_from(Incident).where(*conditions)) or 0)
    agg = _incident_aggregates(db, [r.id for r in rows])
    return [incident_summary(r, agg[r.id]) for r in rows], total


def get_incident_detail(db: Session, incident_id: uuid.UUID) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise not_found("Incident")
    agg = _incident_aggregates(db, [inc.id])[inc.id]
    out = incident_summary(inc, agg)
    dets = list(
        db.scalars(
            select(Detection)
            .join(IncidentDetection, IncidentDetection.detection_id == Detection.id)
            .where(IncidentDetection.incident_id == inc.id)
            .order_by(Detection.window_end)
        )
    )
    evidence = evidence_for(db, [d.id for d in dets])
    detections: list[dict[str, Any]] = []
    for det_row in dets:
        item = detection_out(det_row, len(evidence[det_row.id]), inc.id)
        item["evidence"] = evidence[det_row.id]
        detections.append(item)
    actions = list(
        db.scalars(
            select(IncidentAction).where(IncidentAction.incident_id == inc.id).order_by(IncidentAction.created_at)
        )
    )
    timeline: list[dict[str, Any]] = []
    seen_events: set[uuid.UUID] = set()
    for d in detections:
        for ev in d["evidence"]:
            if ev["id"] in seen_events:
                continue
            seen_events.add(ev["id"])
            who = ev["actor"] or ev["asset"] or "unknown"
            timeline.append(
                {
                    "at": ev["event_time"],
                    "type": "event",
                    "title": f"{ev['kind']} - {who}",
                    "detail": ev["ip"],
                    "ref_id": ev["id"],
                    "is_evidence": True,
                }
            )
        timeline.append(
            {
                "at": d["window_end"],
                "type": "detection",
                "title": f"{d['rule_id']}: {d['title']}",
                "detail": d["description"],
                "ref_id": d["id"],
                "severity": d["severity"],
            }
        )
    for a in actions:
        label = a.action.replace("_", " ")
        if a.to_status and a.action == "status_changed":
            label = f"Status {a.from_status} -> {a.to_status}"
        timeline.append(
            {"at": a.created_at, "type": "action", "title": f"{label} ({a.actor})", "detail": a.note, "ref_id": a.id}
        )
    timeline.sort(key=lambda t: (t["at"], {"event": 0, "detection": 1, "action": 2}[t["type"]]))
    out.update(
        {
            "score_breakdown": inc.score_json,
            "detections": detections,
            "actions": [
                {
                    "id": a.id,
                    "actor": a.actor,
                    "action": a.action,
                    "from_status": a.from_status,
                    "to_status": a.to_status,
                    "note": a.note,
                    "details": a.details_json,
                    "created_at": a.created_at,
                }
                for a in actions
            ],
            "timeline": timeline,
            "allowed_transitions": allowed_transitions(inc.status),
            "ips": sorted(agg["ips"]),
        }
    )
    return out

"""Batch processing: normalise -> dedupe -> store -> detect -> correlate.

``process_batch`` is synchronous and runs inside one database transaction,
so a batch is either fully committed (events, detections, incidents, audit
actions and stream notifications together) or not at all. Re-processing a
batch is safe: events and detections are keyed by fingerprints.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, false, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from sentinel_api.models import (
    Detection,
    DetectionEvent,
    Event,
    ImportJob,
    ImportReject,
    Incident,
    IncidentAction,
    IncidentDetection,
    ReplayRun,
    Rule,
)
from sentinel_api.services.audit import publish
from sentinel_detector.envelope import EventKind, RuleEvent
from sentinel_detector.lifecycle import ACTIVE_STATUSES, CORRELATION_WINDOW, IncidentSpan, correlates
from sentinel_detector.normalise import NormalisationError, SourceContext, normalise_record
from sentinel_detector.rules import (
    RULES,
    ActiveRule,
    BruteForceRule,
    DetectionCandidate,
    MinuteBucket,
    PriorDetection,
    ProcessBurstRule,
    RuleConfigError,
    RuleContext,
    VolumeAnomalyRule,
    run_event_rules,
)
from sentinel_detector.scoring import combine_incident_score

logger = logging.getLogger("sentinel.pipeline")

MAX_REJECTS_PER_JOB = 1000
MAX_RULE_WINDOW_EVENTS = 50_000
AUTH_KINDS = (EventKind.AUTH_FAILURE.value, EventKind.AUTH_SUCCESS.value)


@dataclass(slots=True)
class RawItem:
    line_no: int
    record: dict[str, Any] | None
    raw_bytes: bytes | None = None
    dedupe_key: str | None = None
    parse_error: tuple[str, str] | None = None  # (field, reason)
    excerpt: str = ""


@dataclass(slots=True)
class Batch:
    source_id: uuid.UUID
    source_kind: str
    is_demo: bool
    items: list[RawItem]
    import_job_id: uuid.UUID | None = None
    replay_id: uuid.UUID | None = None


@dataclass(slots=True)
class BatchResult:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    detections: list[uuid.UUID] = field(default_factory=list)
    incidents_created: list[uuid.UUID] = field(default_factory=list)
    incidents_updated: list[uuid.UUID] = field(default_factory=list)


def _excerpt(value: str) -> str:
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in value[:200])
    return cleaned


def process_batch(db: Session, batch: Batch, now: datetime | None = None) -> BatchResult:
    now = now or datetime.now(UTC)
    ctx = SourceContext(source_kind=batch.source_kind, received_at=now)
    result = BatchResult()
    rows: dict[str, dict[str, Any]] = {}
    rejects: list[tuple[int, str, str, str]] = []
    in_batch_dupes = 0

    for item in batch.items:
        if item.parse_error is not None:
            rejects.append((item.line_no, item.parse_error[0], item.parse_error[1], item.excerpt))
            continue
        assert item.record is not None
        try:
            ne = normalise_record(item.record, ctx, raw_bytes=item.raw_bytes, dedupe_key=item.dedupe_key)
        except NormalisationError as exc:
            rejects.append((item.line_no, exc.field[:64], exc.message[:300], item.excerpt))
            continue
        if ne.fingerprint in rows:
            in_batch_dupes += 1
            continue
        rows[ne.fingerprint] = {
            "id": uuid.uuid4(),
            "source_id": batch.source_id,
            "event_time": ne.event_time,
            "received_at": now,
            "kind": ne.kind,
            "actor": ne.actor,
            "asset": ne.asset,
            "ip": ne.ip,
            "data_json": ne.data,
            "raw_json": ne.raw,
            "raw_hash": ne.raw_hash,
            "fingerprint": ne.fingerprint,
            "schema_version": ne.schema_version,
            "is_demo": batch.is_demo,
        }

    inserted: list[Any] = []
    if rows:
        stmt = (
            pg_insert(Event)
            .values(list(rows.values()))
            .on_conflict_do_nothing(index_elements=["fingerprint"])
            .returning(Event.id, Event.event_time, Event.kind, Event.actor, Event.asset, Event.is_demo)
        )
        inserted = list(db.execute(stmt).all())
    result.accepted = len(inserted)
    result.duplicates = len(rows) - len(inserted) + in_batch_dupes
    result.rejected = len(rejects)

    if batch.import_job_id is not None:
        _record_import_progress(db, batch.import_job_id, result, rejects, len(batch.items))
    if batch.replay_id is not None:
        db.execute(
            update(ReplayRun)
            .where(ReplayRun.id == batch.replay_id)
            .values(events_emitted=ReplayRun.events_emitted + len(batch.items))
        )

    if inserted:
        detect_and_correlate(db, inserted, result)

    publish(
        db,
        "ingest.batch",
        str(batch.import_job_id or batch.replay_id or batch.source_id),
        {
            "accepted": result.accepted,
            "duplicates": result.duplicates,
            "rejected": result.rejected,
            "is_demo": batch.is_demo,
            "import_job_id": str(batch.import_job_id) if batch.import_job_id else None,
            "replay_id": str(batch.replay_id) if batch.replay_id else None,
        },
    )
    return result


def _record_import_progress(
    db: Session,
    job_id: uuid.UUID,
    result: BatchResult,
    rejects: list[tuple[int, str, str, str]],
    total: int,
) -> None:
    current = db.scalar(select(ImportJob.rejected).where(ImportJob.id == job_id)) or 0
    room = max(0, MAX_REJECTS_PER_JOB - current)
    for line_no, fld, reason, excerpt in rejects[:room]:
        db.add(ImportReject(import_job_id=job_id, line_no=line_no, field=fld, reason=reason, excerpt=excerpt))
    db.execute(
        update(ImportJob)
        .where(ImportJob.id == job_id)
        .values(
            rows_total=ImportJob.rows_total + total,
            accepted=ImportJob.accepted + result.accepted,
            duplicates=ImportJob.duplicates + result.duplicates,
            rejected=ImportJob.rejected + result.rejected,
        )
    )


# --- detection --------------------------------------------------------------------
def load_active_rules(db: Session, only: str | None = None) -> list[ActiveRule]:
    active: list[ActiveRule] = []
    query = select(Rule).where(Rule.enabled.is_(True))
    if only:
        query = query.where(Rule.id == only)
    for row in db.scalars(query):
        impl = RULES.get(row.id)
        if impl is None:
            continue
        try:
            config = impl.validate_config(row.config_json or {})
        except RuleConfigError:
            logger.warning("rule %s has invalid stored config; using defaults", row.id)
            config = impl.default_config()
        active.append(ActiveRule(rule=impl, config=config, severity=row.severity, version=row.version))
    return active


def _to_rule_events(rows: Sequence[Event]) -> list[RuleEvent]:
    return [
        RuleEvent(
            id=str(r.id),
            event_time=r.event_time,
            kind=r.kind,
            actor=r.actor,
            asset=r.asset,
            ip=r.ip,
            data=r.data_json or {},
            is_demo=r.is_demo,
            fingerprint=r.fingerprint,
        )
        for r in rows
    ]


def load_rule_window(
    db: Session, active: list[ActiveRule], tmin: datetime, tmax: datetime, actors: set[str], assets: set[str]
) -> list[Event]:
    by_id = {a.rule.id: a for a in active}
    events: list[Event] = []
    auth_rules = [a for a in active if a.rule.kinds & set(AUTH_KINDS)]
    if auth_rules and actors:
        back = max(a.rule.lookback(a.config) for a in auth_rules)
        events += db.scalars(
            select(Event)
            .where(
                Event.kind.in_(AUTH_KINDS),
                Event.actor.in_(actors),
                Event.event_time >= tmin - back,
                Event.event_time <= tmax + timedelta(minutes=15),
            )
            .order_by(Event.event_time)
            .limit(MAX_RULE_WINDOW_EVENTS)
        ).all()
    burst = by_id.get(ProcessBurstRule.id)
    if burst and assets:
        back = burst.rule.lookback(burst.config)
        events += db.scalars(
            select(Event)
            .where(
                Event.kind == EventKind.PROCESS_START.value,
                Event.asset.in_(assets),
                Event.event_time >= tmin - back,
                Event.event_time <= tmax + back,
            )
            .order_by(Event.event_time)
            .limit(MAX_RULE_WINDOW_EVENTS)
        ).all()
    return events


def build_context(
    db: Session, active: list[ActiveRule], tmin: datetime, tmax: datetime, actors: set[str], assets: set[str]
) -> RuleContext:
    ctx = RuleContext()
    rule_ids = [a.rule.id for a in active]
    if not rule_ids:
        return ctx
    entity_filter = or_(
        Detection.actor.in_(actors) if actors else false(),
        Detection.asset.in_(assets) if assets else false(),
        Detection.rule_id == VolumeAnomalyRule.id,
    )
    existing = db.execute(
        select(
            Detection.id,
            Detection.rule_id,
            Detection.entity_key,
            Detection.window_end,
            Detection.actor,
            Detection.ip,
            Detection.fingerprint,
        ).where(
            Detection.rule_id.in_(rule_ids),
            entity_filter,
            Detection.window_end >= tmin - timedelta(days=1),
            Detection.window_end <= tmax + timedelta(days=1),
        )
    ).all()
    brute_ids = []
    for row in existing:
        ctx.existing_triggers.setdefault((row.rule_id, row.entity_key), []).append(row.window_end)
        if row.rule_id == BruteForceRule.id:
            brute_ids.append(row)
    if brute_ids:
        evidence: dict[uuid.UUID, list[str]] = defaultdict(list)
        for det_id, ev_id in db.execute(
            select(DetectionEvent.detection_id, DetectionEvent.event_id)
            .where(DetectionEvent.detection_id.in_([b.id for b in brute_ids]))
            .order_by(DetectionEvent.position)
        ):
            evidence[det_id].append(str(ev_id))
        for b in brute_ids:
            ctx.prior_detections.append(
                PriorDetection(
                    rule_id=b.rule_id,
                    actor=b.actor,
                    ip=b.ip,
                    trigger_time=b.window_end,
                    fingerprint=b.fingerprint,
                    evidence_ids=tuple(evidence.get(b.id, [])),
                )
            )
    return ctx


def evaluate_volume(
    db: Session, ar: ActiveRule, tmin: datetime, tmax: datetime, ctx: RuleContext
) -> list[DetectionCandidate]:
    rule = ar.rule
    assert isinstance(rule, VolumeAnomalyRule)
    start = (tmin - rule.lookback(ar.config)).replace(second=0, microsecond=0)
    end = tmax.replace(second=0, microsecond=0)
    minute = func.date_trunc("minute", Event.event_time)
    counts = {
        row[0]: (row[1], row[2])
        for row in db.execute(
            select(minute, func.count(), func.bool_and(Event.is_demo))
            .where(Event.event_time >= start, Event.event_time < end + timedelta(minutes=1))
            .group_by(minute)
        )
    }
    buckets = []
    t = start
    while t <= end:
        count, demo = counts.get(t, (0, False))
        buckets.append(MinuteBucket(start=t, count=int(count), is_demo=bool(demo)))
        t += timedelta(minutes=1)
    out = []
    for cand in rule.evaluate_series(buckets, ar.config, ar.severity, ctx):
        ids = db.scalars(
            select(Event.id)
            .where(Event.event_time >= cand.window_start, Event.event_time < cand.window_end)
            .order_by(Event.event_time)
            .limit(50)
        ).all()
        out.append(dataclasses.replace(cand, evidence_ids=tuple(str(i) for i in ids)))
    return out


def detect_and_correlate(db: Session, inserted: Sequence[Any], result: BatchResult) -> None:
    active = load_active_rules(db)
    if not active:
        return
    tmin = min(r.event_time for r in inserted)
    tmax = max(r.event_time for r in inserted)
    actors = {r.actor for r in inserted if r.actor and r.kind in AUTH_KINDS}
    assets = {r.asset for r in inserted if r.asset and r.kind == EventKind.PROCESS_START.value}
    window_rows = load_rule_window(db, active, tmin, tmax, actors, assets)
    demo_by_id = {str(r.id): r.is_demo for r in window_rows}
    ctx = build_context(db, active, tmin, tmax, actors, assets)
    found = run_event_rules(active, _to_rule_events(window_rows), ctx)
    for ar in active:
        if isinstance(ar.rule, VolumeAnomalyRule):
            found += [(ar, c) for c in evaluate_volume(db, ar, tmin, tmax, ctx)]
    for ar, cand in sorted(found, key=lambda pair: pair[1].window_end):
        is_demo = any(demo_by_id.get(eid, False) for eid in cand.evidence_ids) or all(r.is_demo for r in inserted)
        det_id = persist_detection(db, ar, cand, is_demo)
        if det_id is None:
            continue
        result.detections.append(det_id)
        incident_id, created = correlate_detection(db, det_id)
        (result.incidents_created if created else result.incidents_updated).append(incident_id)


def persist_detection(db: Session, ar: ActiveRule, cand: DetectionCandidate, is_demo: bool) -> uuid.UUID | None:
    det_id = uuid.uuid4()
    stmt = (
        pg_insert(Detection)
        .values(
            id=det_id,
            rule_id=cand.rule_id,
            rule_version=ar.version,
            severity=cand.score.severity,
            score=cand.score.total,
            confidence=cand.confidence,
            title=cand.title[:300],
            description=cand.rationale,
            explanation_json={**cand.explanation, "related_fingerprints": list(cand.related_fingerprints)},
            score_json=cand.score.to_dict(),
            entity_key=cand.key[:300],
            actor=cand.actor,
            asset=cand.asset,
            ip=cand.ip,
            window_start=cand.window_start,
            window_end=cand.window_end,
            fingerprint=cand.fingerprint,
            is_demo=is_demo,
        )
        .on_conflict_do_nothing(index_elements=["fingerprint"])
        .returning(Detection.id)
    )
    inserted = db.execute(stmt).scalar_one_or_none()
    if inserted is None:
        return None
    evidence_uuids = []
    for eid in cand.evidence_ids:
        try:
            evidence_uuids.append(uuid.UUID(eid))
        except ValueError:
            continue
    existing = set(db.scalars(select(Event.id).where(Event.id.in_(evidence_uuids))).all()) if evidence_uuids else set()
    seen: set[uuid.UUID] = set()
    for pos, eid_uuid in enumerate(evidence_uuids):
        if eid_uuid in existing and eid_uuid not in seen:
            seen.add(eid_uuid)
            db.add(DetectionEvent(detection_id=inserted, event_id=eid_uuid, position=pos))
    db.flush()
    publish(
        db,
        "detection.created",
        str(inserted),
        {"rule_id": cand.rule_id, "severity": cand.score.severity, "score": cand.score.total, "title": cand.title},
    )
    return inserted


def _incident_entities(db: Session, incident_ids: list[uuid.UUID]) -> dict[uuid.UUID, tuple[set[str], set[str]]]:
    out: dict[uuid.UUID, tuple[set[str], set[str]]] = {i: (set(), set()) for i in incident_ids}
    for inc_id, actor, asset in db.execute(
        select(IncidentDetection.incident_id, Detection.actor, Detection.asset)
        .join(Detection, Detection.id == IncidentDetection.detection_id)
        .where(IncidentDetection.incident_id.in_(incident_ids))
    ):
        if actor:
            out[inc_id][0].add(actor)
        if asset:
            out[inc_id][1].add(asset)
    return out


def correlate_detection(db: Session, detection_id: uuid.UUID) -> tuple[uuid.UUID, bool]:
    """Attach the detection to a matching active incident or open a new one."""
    det = db.get(Detection, detection_id)
    assert det is not None
    entity_match = []
    if det.actor:
        entity_match.append(Detection.actor == det.actor)
    if det.asset:
        entity_match.append(Detection.asset == det.asset)
    incident: Incident | None = None
    if entity_match:
        candidate_ids = list(
            db.scalars(
                select(Incident.id)
                .join(IncidentDetection, IncidentDetection.incident_id == Incident.id)
                .join(Detection, Detection.id == IncidentDetection.detection_id)
                .where(
                    Incident.status.in_(ACTIVE_STATUSES),
                    Incident.is_demo.is_(det.is_demo),
                    or_(*entity_match),
                    and_(
                        Incident.last_seen >= det.window_start - CORRELATION_WINDOW,
                        Incident.first_seen <= det.window_end + CORRELATION_WINDOW,
                    ),
                )
                .distinct()
            )
        )
        if candidate_ids:
            entities = _incident_entities(db, candidate_ids)
            rows = db.scalars(
                select(Incident)
                .where(Incident.id.in_(candidate_ids))
                .order_by(Incident.last_seen.desc())
                .with_for_update()
            ).all()
            for row in rows:
                span = IncidentSpan(
                    row.first_seen,
                    row.last_seen,
                    frozenset(entities[row.id][0]),
                    frozenset(entities[row.id][1]),
                    row.status,
                )
                if correlates(span, det.actor, det.asset, det.window_start, det.window_end):
                    incident = row
                    break

    created = incident is None
    if incident is None:
        incident = Incident(
            title=det.title,
            severity=det.severity,
            status="open",
            risk_score=det.score,
            first_seen=det.window_start,
            last_seen=det.window_end,
            is_demo=det.is_demo,
            version=1,
        )
        db.add(incident)
        db.flush()
    db.add(IncidentDetection(incident_id=incident.id, detection_id=det.id))
    db.flush()

    scores = db.execute(
        select(Detection.rule_id, Detection.score, Detection.severity, Detection.title)
        .join(IncidentDetection, IncidentDetection.detection_id == Detection.id)
        .where(IncidentDetection.incident_id == incident.id)
    ).all()
    combined = combine_incident_score([(r.rule_id, r.score, r.severity) for r in scores])
    strongest = max(scores, key=lambda r: r.score)
    previous_severity = incident.severity
    incident.risk_score = combined.total
    incident.severity = combined.severity
    incident.score_json = combined.to_dict()
    incident.title = strongest.title[:300]
    incident.first_seen = min(incident.first_seen, det.window_start)
    incident.last_seen = max(incident.last_seen, det.window_end)
    incident.updated_at = datetime.now(UTC)
    if not created:
        incident.version += 1
    details = {"detection_id": str(det.id), "rule_id": det.rule_id, "severity": det.severity, "score": det.score}
    db.add(
        IncidentAction(
            incident_id=incident.id,
            actor="system",
            action="created" if created else "detection_added",
            from_status=None,
            to_status=incident.status if created else None,
            note=det.title,
            details_json=details,
        )
    )
    if not created and previous_severity != incident.severity:
        db.add(
            IncidentAction(
                incident_id=incident.id,
                actor="system",
                action="severity_changed",
                note=f"Severity {previous_severity} -> {incident.severity}: {combined.severity_reason}",
                details_json={"from": previous_severity, "to": incident.severity},
            )
        )
    db.flush()
    publish(
        db,
        "incident.created" if created else "incident.updated",
        str(incident.id),
        {
            "severity": incident.severity,
            "status": incident.status,
            "title": incident.title,
            "risk_score": incident.risk_score,
            "version": incident.version,
        },
    )
    return incident.id, created


def storage_used(db: Session) -> int:
    """Fast approximate event count (planner statistics), exact for small tables."""
    approx = db.execute(text("SELECT reltuples::bigint FROM pg_class WHERE relname = 'event'")).scalar() or 0
    if approx < 100_000:
        return int(db.scalar(select(func.count()).select_from(Event)) or 0)
    return int(approx)

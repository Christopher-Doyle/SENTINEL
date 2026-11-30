"""State-changing operations: incident triage, rule tuning and data purge."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from sentinel_api.errors import DomainError, not_found
from sentinel_api.models import (
    Detection,
    Event,
    ImportJob,
    Incident,
    IncidentAction,
    ReplayRun,
    Rule,
    RuleRevision,
    Source,
)
from sentinel_api.schemas import DryRunRequest, IncidentPatch, RuleUpdate
from sentinel_api.services.audit import audit, publish, rowcount
from sentinel_api.services.pipeline import load_rule_window
from sentinel_api.services.queries import get_incident_detail
from sentinel_detector.envelope import RuleEvent
from sentinel_detector.lifecycle import TransitionError, check_transition
from sentinel_detector.normalise import SourceContext, normalise_record
from sentinel_detector.rules import (
    DEFAULT_ENABLED,
    RULES,
    ActiveRule,
    RuleConfigError,
    RuleContext,
    VolumeAnomalyRule,
    run_event_rules,
)
from sentinel_detector.synthetic import SCENARIO_DURATION, generate

# --- incidents ----------------------------------------------------------------------


def patch_incident(db: Session, incident_id: uuid.UUID, patch: IncidentPatch, actor: str) -> dict[str, Any]:
    """Apply a guarded status/assignee change with optimistic version matching."""
    changes = patch.model_fields_set - {"version"}
    if not changes:
        raise DomainError(400, "Nothing to change.", fields=[{"field": "request", "message": "no changes supplied"}])
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise not_found("Incident")
    if inc.version != patch.version:
        raise DomainError(
            409,
            "This incident changed since you loaded it. Reload to see the latest state.",
            extra={"current_version": inc.version},
        )

    values: dict[str, Any] = {}
    actions: list[IncidentAction] = []
    if "status" in changes and patch.status is not None:
        try:
            check_transition(inc.status, patch.status)
        except TransitionError as exc:
            raise DomainError(422, str(exc), fields=[{"field": "status", "message": str(exc)}]) from exc
        if patch.status == "resolved":
            if patch.resolution is None:
                raise DomainError(
                    422,
                    "A resolution is required to resolve an incident.",
                    fields=[{"field": "resolution", "message": "required when resolving"}],
                )
            if not patch.note:
                raise DomainError(
                    422,
                    "A resolution note is required to resolve an incident.",
                    fields=[{"field": "note", "message": "required when resolving"}],
                )
            values["resolution"] = patch.resolution
        elif patch.status == "reopened":
            if not patch.note:
                raise DomainError(
                    422,
                    "Explain why the incident is being reopened.",
                    fields=[{"field": "note", "message": "required when reopening"}],
                )
            values["resolution"] = None
        values["status"] = patch.status
        actions.append(
            IncidentAction(
                incident_id=inc.id,
                actor=actor,
                action="status_changed",
                from_status=inc.status,
                to_status=patch.status,
                note=patch.note,
                details_json={"resolution": patch.resolution} if patch.resolution else {},
            )
        )
    elif "resolution" in changes and patch.resolution is not None:
        raise DomainError(
            422,
            "A resolution can only be set while resolving.",
            fields=[{"field": "resolution", "message": "only valid with status=resolved"}],
        )

    if "assignee" in changes:
        if inc.status == "resolved" and values.get("status") != "reopened":
            raise DomainError(
                422,
                "Reopen a resolved incident before reassigning it.",
                fields=[{"field": "assignee", "message": "incident is resolved"}],
            )
        if patch.assignee != inc.assignee:
            values["assignee"] = patch.assignee
            actions.append(
                IncidentAction(
                    incident_id=inc.id,
                    actor=actor,
                    action="assigned" if patch.assignee else "unassigned",
                    note=None,
                    details_json={"from": inc.assignee, "to": patch.assignee},
                )
            )

    if "note" in changes and patch.note and "status" not in changes:
        actions.append(IncidentAction(incident_id=inc.id, actor=actor, action="note", note=patch.note))

    if not actions:
        raise DomainError(400, "Nothing to change.", fields=[{"field": "request", "message": "no effective changes"}])

    values.update(version=Incident.version + 1, updated_at=datetime.now(UTC))
    updated = rowcount(
        db.execute(update(Incident).where(Incident.id == inc.id, Incident.version == patch.version).values(**values))
    )
    if updated != 1:
        db.rollback()
        raise DomainError(409, "This incident changed since you loaded it. Reload to see the latest state.")
    for action in actions:
        db.add(action)
    audit(
        db,
        "incident.updated",
        actor=actor,
        target_type="incident",
        target_id=str(inc.id),
        details={"changes": sorted(changes), "status": values.get("status"), "assignee_changed": "assignee" in values},
    )
    db.flush()
    db.refresh(inc)
    publish(
        db,
        "incident.updated",
        str(inc.id),
        {
            "status": inc.status,
            "severity": inc.severity,
            "title": inc.title,
            "version": inc.version,
            "risk_score": inc.risk_score,
        },
    )
    db.commit()
    return get_incident_detail(db, inc.id)


# --- rules ----------------------------------------------------------------------------


def ensure_rules(db: Session) -> int:
    """Insert any built-in rule missing from the database (reference data, idempotent)."""
    existing = set(db.scalars(select(Rule.id)))
    created = 0
    for rule in RULES.values():
        if rule.id in existing:
            continue
        enabled = DEFAULT_ENABLED.get(rule.id, True)
        config = rule.default_config()
        db.add(
            Rule(
                id=rule.id,
                version=1,
                name=rule.name,
                enabled=enabled,
                severity=rule.default_severity,
                config_json=config,
            )
        )
        db.flush()
        db.add(
            RuleRevision(
                rule_id=rule.id,
                version=1,
                enabled=enabled,
                severity=rule.default_severity,
                config_json=config,
                changed_by="system",
                note="Built-in default",
            )
        )
        created += 1
    if created:
        audit(db, "rules.seeded", actor="system", details={"created": created})
    db.commit()
    return created


def rule_out(db: Session, row: Rule) -> dict[str, Any]:
    impl = RULES[row.id]
    count = db.scalar(select(func.count()).select_from(Detection).where(Detection.rule_id == row.id)) or 0
    desc = impl.describe()
    return {
        "id": row.id,
        "name": impl.name,
        "description": impl.description,
        "version": row.version,
        "enabled": row.enabled,
        "severity": row.severity,
        "default_severity": impl.default_severity,
        "config": impl.validate_config(row.config_json or {}),
        "params": desc["params"],
        "attack_reference": impl.attack_reference,
        "entity": impl.entity,
        "updated_at": row.updated_at,
        "detection_count": int(count),
    }


def rule_detail(db: Session, rule_id: str) -> dict[str, Any]:
    row = db.get(Rule, rule_id)
    if row is None or rule_id not in RULES:
        raise not_found("Rule")
    out = rule_out(db, row)
    out["revisions"] = [
        {
            "version": r.version,
            "enabled": r.enabled,
            "severity": r.severity,
            "config": r.config_json,
            "changed_by": r.changed_by,
            "note": r.note,
            "created_at": r.created_at,
        }
        for r in db.scalars(
            select(RuleRevision).where(RuleRevision.rule_id == rule_id).order_by(RuleRevision.version.desc())
        )
    ]
    return out


def update_rule(db: Session, rule_id: str, body: RuleUpdate, actor: str) -> dict[str, Any]:
    row = db.get(Rule, rule_id)
    if row is None or rule_id not in RULES:
        raise not_found("Rule")
    if row.version != body.version:
        raise DomainError(
            409,
            "This rule changed since you loaded it. Reload and re-apply your change.",
            extra={"current_version": row.version},
        )
    impl = RULES[rule_id]
    new_config = dict(row.config_json or {})
    if body.config is not None:
        new_config.update(body.config)
    try:
        validated = impl.validate_config(new_config)
    except RuleConfigError as exc:
        raise DomainError(
            422, f"Invalid threshold: {exc.message}", fields=[{"field": f"config.{exc.field}", "message": exc.message}]
        ) from exc
    enabled = row.enabled if body.enabled is None else body.enabled
    severity = body.severity or row.severity
    if validated == impl.validate_config(row.config_json or {}) and enabled == row.enabled and severity == row.severity:
        raise DomainError(400, "Nothing to change.", fields=[{"field": "request", "message": "no effective changes"}])
    updated = rowcount(
        db.execute(
            update(Rule)
            .where(Rule.id == rule_id, Rule.version == body.version)
            .values(
                config_json=validated,
                enabled=enabled,
                severity=severity,
                version=Rule.version + 1,
                updated_at=datetime.now(UTC),
            )
        )
    )
    if updated != 1:
        db.rollback()
        raise DomainError(409, "This rule changed since you loaded it. Reload and re-apply your change.")
    db.add(
        RuleRevision(
            rule_id=rule_id,
            version=body.version + 1,
            enabled=enabled,
            severity=severity,
            config_json=validated,
            changed_by=actor,
            note=body.note,
        )
    )
    audit(
        db,
        "rule.updated",
        actor=actor,
        target_type="rule",
        target_id=rule_id,
        details={"version": body.version + 1, "enabled": enabled, "severity": severity, "config": validated},
    )
    publish(db, "rule.updated", rule_id, {"version": body.version + 1, "enabled": enabled})
    db.commit()
    return rule_detail(db, rule_id)


def dry_run_rule(db: Session, rule_id: str, body: DryRunRequest) -> dict[str, Any]:
    """Evaluate a rule (optionally with proposed thresholds) without persisting anything."""
    row = db.get(Rule, rule_id)
    if row is None or rule_id not in RULES:
        raise not_found("Rule")
    impl = RULES[rule_id]
    if isinstance(impl, VolumeAnomalyRule):
        raise DomainError(422, "Dry-run is not available for aggregate rules.")
    config_in = dict(row.config_json or {})
    if body.config:
        config_in.update(body.config)
    try:
        config = impl.validate_config(config_in)
    except RuleConfigError as exc:
        raise DomainError(
            422, f"Invalid threshold: {exc.message}", fields=[{"field": f"config.{exc.field}", "message": exc.message}]
        ) from exc
    severity = body.severity or row.severity
    active = ActiveRule(rule=impl, config=config, severity=severity, version=row.version)
    events: list[RuleEvent]
    if body.sample == "scenario":
        now = datetime.now(UTC)
        ctx = SourceContext("synthetic", now)
        events = []
        for i, ev in enumerate(generate(body.scenario, body.seed, now - SCENARIO_DURATION)):
            ne = normalise_record(ev.record, ctx, dedupe_key=ev.dedupe_key)
            events.append(
                RuleEvent(
                    id=f"sample-{i}",
                    event_time=ne.event_time,
                    kind=ne.kind,
                    actor=ne.actor,
                    asset=ne.asset,
                    ip=ne.ip,
                    data=ne.data,
                    is_demo=True,
                    fingerprint=ne.fingerprint,
                )
            )
        sample = f"synthetic scenario '{body.scenario}' (seed {body.seed})"
    else:
        latest = db.scalar(select(func.max(Event.event_time)))
        events = []
        if latest is not None:
            tmin = latest - timedelta(hours=1)
            actors = set(
                db.scalars(
                    select(Event.actor).where(Event.event_time >= tmin, Event.actor.is_not(None)).distinct().limit(5000)
                )
            )
            assets = set(
                db.scalars(
                    select(Event.asset).where(Event.event_time >= tmin, Event.asset.is_not(None)).distinct().limit(5000)
                )
            )
            rows = load_rule_window(db, [active], tmin, latest, {a for a in actors if a}, {a for a in assets if a})
            events = [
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
        sample = "stored events from the most recent hour of activity"
    ctx_rules = [active]
    if rule_id == "ST-R002":
        # The dependent rule needs brute-force detections from the same sample.
        bf = db.get(Rule, "ST-R001")
        if bf is not None:
            bf_impl = RULES["ST-R001"]
            ctx_rules.insert(
                0,
                ActiveRule(
                    rule=bf_impl,
                    config=bf_impl.validate_config(bf.config_json or {}),
                    severity=bf.severity,
                    version=bf.version,
                ),
            )
    found = [c for ar, c in run_event_rules(ctx_rules, events, RuleContext()) if c.rule_id == rule_id]
    return {
        "rule_id": rule_id,
        "sample": sample,
        "events_evaluated": len(events),
        "detections": [
            {
                "title": c.title,
                "rationale": c.rationale,
                "severity": c.score.severity,
                "score": c.score.total,
                "evidence_count": len(c.evidence_ids),
                "window_start": c.window_start,
                "window_end": c.window_end,
            }
            for c in found
        ],
        "note": "Dry-run only: nothing was stored and no incidents were changed.",
    }


# --- purge ----------------------------------------------------------------------------


def purge(db: Session, scope: str, confirm: str, actor: str) -> dict[str, Any]:
    expected = f"PURGE {scope.upper()}"
    if confirm != expected:
        raise DomainError(
            422,
            f"Type '{expected}' to confirm this permanent deletion.",
            fields=[{"field": "confirm", "message": f"must equal '{expected}'"}],
        )
    demo_filter = {"demo": [True], "imported": [False], "all": [True, False]}[scope]
    incidents = rowcount(db.execute(delete(Incident).where(Incident.is_demo.in_(demo_filter))))
    detections = rowcount(db.execute(delete(Detection).where(Detection.is_demo.in_(demo_filter))))
    # Evidence links for remaining detections (none for these scopes) would block event deletion.
    events = rowcount(db.execute(delete(Event).where(Event.is_demo.in_(demo_filter))))
    source_ids = list(db.scalars(select(Source.id).where(Source.is_demo.in_(demo_filter))))
    if source_ids:
        db.execute(delete(ImportJob).where(ImportJob.source_id.in_(source_ids)))
        db.execute(
            delete(ReplayRun)
            .where(ReplayRun.source_id.in_(source_ids))
            .where(ReplayRun.status.not_in(("running", "paused")))
        )
    sources = 0
    if source_ids:
        still_used = set(db.scalars(select(ReplayRun.source_id).where(ReplayRun.source_id.in_(source_ids))))
        removable = [s for s in source_ids if s not in still_used]
        if removable:
            sources = rowcount(db.execute(delete(Source).where(Source.id.in_(removable))))
    result = {
        "scope": scope,
        "events_deleted": int(events),
        "detections_deleted": int(detections),
        "incidents_deleted": int(incidents),
        "sources_deleted": int(sources),
    }
    audit(db, "data.purged", actor=actor, target_type="data", target_id=scope, details=result)
    publish(db, "data.purged", scope, result)
    db.commit()
    return result


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()

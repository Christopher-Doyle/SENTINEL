"""Analyst read/write endpoints: events, detections, incidents, reports and rules."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel_api.db import get_db
from sentinel_api.errors import DomainError
from sentinel_api.models import Rule
from sentinel_api.schemas import (
    DetectionDetail,
    DetectionPage,
    DryRunRequest,
    DryRunResult,
    EventDetail,
    EventPage,
    IncidentDetail,
    IncidentPage,
    IncidentPatch,
    RuleDetail,
    RuleOut,
    RuleUpdate,
    Severity,
    Status,
)
from sentinel_api.security import (
    OWNER,
    MutationDep,
    SessionDep,
    enforce_rate_limit,
    get_access_token,
    mutation_limiter,
)
from sentinel_api.services import queries
from sentinel_api.services.audit import audit
from sentinel_api.services.reports import build_report, render_json, render_markdown
from sentinel_api.services.workflow import dry_run_rule, patch_incident, rule_detail, rule_out, update_rule
from sentinel_detector.envelope import EVENT_KINDS

router = APIRouter(prefix="/api/v1", tags=["analysis"])
DB = Annotated[Session, Depends(get_db)]
Origin = Literal["demo", "imported"]
Short = Annotated[str | None, Query(max_length=128)]


def _check_range(since: datetime | None, until: datetime | None) -> None:
    for name, value in (("since", since), ("until", until)):
        if value is not None and value.tzinfo is None:
            raise DomainError(
                400,
                f"'{name}' must include a timezone offset.",
                fields=[{"field": name, "message": "timezone offset required"}],
            )
    if since and until and since > until:
        raise DomainError(400, "'since' must be before 'until'.", fields=[{"field": "since", "message": "after until"}])


# --- events ----------------------------------------------------------------------------
@router.get("/events", response_model=EventPage, summary="Cursor-paginated, filterable event list")
def events(
    _: SessionDep,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    actor: Short = None,
    asset: Short = None,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    source_id: uuid.UUID | None = None,
    origin: Origin | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    q: Short = None,
) -> dict[str, Any]:
    if kind and kind not in EVENT_KINDS:
        raise DomainError(
            400, "Unknown event kind.", fields=[{"field": "kind", "message": f"one of {sorted(EVENT_KINDS)}"}]
        )
    _check_range(since, until)
    items, next_cursor = queries.list_events(
        db,
        limit=limit,
        cursor=cursor,
        kind=kind,
        actor=actor,
        asset=asset,
        ip=ip,
        source_id=source_id,
        origin=origin,
        since=since,
        until=until,
        q=q,
    )
    return {"items": items, "next_cursor": next_cursor}


@router.get("/events/{event_id}", response_model=EventDetail, summary="Event with raw (redacted) record")
def event_detail(event_id: uuid.UUID, _: SessionDep, db: DB) -> dict[str, Any]:
    return queries.get_event(db, event_id)


# --- detections ---------------------------------------------------------------------------
@router.get("/detections", response_model=DetectionPage, summary="Detections with explanations")
def detections(
    _: SessionDep,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    rule_id: Annotated[str | None, Query(max_length=16)] = None,
    severity: Severity | None = None,
) -> dict[str, Any]:
    items, total = queries.list_detections(db, limit=limit, offset=offset, rule_id=rule_id, severity=severity)
    return {"items": items, "total": total}


@router.get("/detections/{detection_id}", response_model=DetectionDetail, summary="Detection with evidence")
def detection_detail(detection_id: uuid.UUID, _: SessionDep, db: DB) -> dict[str, Any]:
    return queries.get_detection(db, detection_id)


# --- incidents ------------------------------------------------------------------------------
@router.get("/incidents", response_model=IncidentPage, summary="List incidents by severity/status/time")
def incidents(
    _: SessionDep,
    db: DB,
    status: Annotated[list[Status] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    assignee: Annotated[str | None, Query(max_length=64)] = None,
    q: Short = None,
    origin: Origin | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    sort: Literal["severity", "recent", "risk"] = "severity",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> dict[str, Any]:
    _check_range(since, until)
    items, total = queries.list_incidents(
        db,
        limit=limit,
        offset=offset,
        statuses=status,
        severities=severity,
        assignee=assignee,
        q=q,
        origin=origin,
        since=since,
        until=until,
        sort=sort,
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetail,
    summary="Incident with evidence, rule explanations and timeline",
)
def incident_detail(incident_id: uuid.UUID, _: SessionDep, db: DB) -> dict[str, Any]:
    return queries.get_incident_detail(db, incident_id)


@router.patch(
    "/incidents/{incident_id}",
    response_model=IncidentDetail,
    summary="Guarded status/assignee change with version precondition",
)
def incident_patch(
    incident_id: uuid.UUID, body: IncidentPatch, request: Request, _: MutationDep, db: DB
) -> dict[str, Any]:
    enforce_rate_limit(mutation_limiter, request)
    return patch_incident(db, incident_id, body, OWNER)


@router.get(
    "/incidents/{incident_id}/report", summary="Export incident report (Markdown or JSON)", response_class=Response
)
def incident_report(
    incident_id: uuid.UUID,
    _: SessionDep,
    db: DB,
    format: Literal["md", "json"] = "md",
    mask: bool = True,
) -> Response:
    detail = queries.get_incident_detail(db, incident_id)
    report = build_report(detail, mask, salt=get_access_token().mask_salt)
    audit(
        db,
        "report.exported",
        target_type="incident",
        target_id=str(incident_id),
        details={"format": format, "masked": mask},
    )
    db.commit()
    short = str(incident_id)[:8]
    if format == "json":
        body, media, ext = render_json(report), "application/json", "json"
    else:
        body, media, ext = render_markdown(report), "text/markdown; charset=utf-8", "md"
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="sentinel-incident-{short}.{ext}"'},
    )


# --- rules ------------------------------------------------------------------------------------
@router.get("/rules", response_model=list[RuleOut], summary="List revisioned detection rules")
def rules(_: SessionDep, db: DB) -> list[dict[str, Any]]:
    return [rule_out(db, r) for r in db.scalars(select(Rule).order_by(Rule.id))]


@router.get("/rules/{rule_id}", response_model=RuleDetail, summary="Rule with revision history")
def rule_get(rule_id: str, _: SessionDep, db: DB) -> dict[str, Any]:
    return rule_detail(db, rule_id[:16])


@router.put("/rules/{rule_id}", response_model=RuleDetail, summary="Update thresholds with version precondition")
def rule_put(rule_id: str, body: RuleUpdate, request: Request, _: MutationDep, db: DB) -> dict[str, Any]:
    enforce_rate_limit(mutation_limiter, request)
    return update_rule(db, rule_id[:16], body, OWNER)


@router.post("/rules/{rule_id}/dry-run", response_model=DryRunResult, summary="Evaluate thresholds without storing")
def rule_dry_run(rule_id: str, body: DryRunRequest, request: Request, _: MutationDep, db: DB) -> dict[str, Any]:
    enforce_rate_limit(mutation_limiter, request)
    return dry_run_rule(db, rule_id[:16], body)

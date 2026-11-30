"""Owner sign-in / sign-out (single-owner local session)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import update
from sqlalchemy.orm import Session

from sentinel_api.config import get_settings
from sentinel_api.db import get_db
from sentinel_api.errors import DomainError
from sentinel_api.models import AnalystSession
from sentinel_api.schemas import LoginRequest, SessionInfo
from sentinel_api.security import (
    CSRF_COOKIE,
    OWNER,
    SESSION_COOKIE,
    MutationDep,
    SessionDep,
    client_key,
    create_session,
    enforce_rate_limit,
    get_access_token,
    login_limiter,
)
from sentinel_api.services.audit import audit

router = APIRouter(prefix="/api/v1/session", tags=["session"])


@router.post("", response_model=SessionInfo, summary="Sign in with the owner access token")
def login(
    body: LoginRequest, request: Request, response: Response, db: Annotated[Session, Depends(get_db)]
) -> SessionInfo:
    enforce_rate_limit(login_limiter, request)
    settings = get_settings()
    if not get_access_token().verify(body.token):
        audit(db, "session.login_failed", actor="anonymous", details={"client": client_key(request)})
        db.commit()
        raise DomainError(401, "Invalid access token.")
    new = create_session(db, settings)
    audit(db, "session.login", details={"client": client_key(request)})
    db.commit()
    max_age = settings.session_ttl_minutes * 60
    response.set_cookie(
        SESSION_COOKIE,
        new.session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        new.csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return SessionInfo(authenticated=True, actor=OWNER, expires_at=new.expires_at, csrf_token=new.csrf_token)


@router.get("", response_model=SessionInfo, summary="Current session")
def whoami(session: SessionDep) -> SessionInfo:
    return SessionInfo(authenticated=True, actor=OWNER, expires_at=session.expires_at)


@router.delete("", status_code=204, summary="Sign out")
def logout(session: MutationDep, response: Response, db: Annotated[Session, Depends(get_db)]) -> Response:
    db.execute(update(AnalystSession).where(AnalystSession.id == session.id).values(revoked=True))
    audit(db, "session.logout")
    db.commit()
    response.status_code = 204
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return response

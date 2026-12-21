"""Read-only API for scripts: `Authorization: Bearer cd_...` with a token made on the account page."""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from crashdesk.db import utcnow
from crashdesk.models import ApiToken, App, Membership
from crashdesk.security.tokens import token_hash
from crashdesk.web.core import Db

router = APIRouter(prefix="/api/v1")


def token_apps(request: Request, db: Db) -> list[App]:
    """The apps this token may read: those it was made for, as long as its owner is still a member of them."""
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.startswith("cd_") or len(token) > 100:
        raise HTTPException(401, "Send a token: Authorization: Bearer cd_...", headers={"WWW-Authenticate": "Bearer"})
    if not request.app.state.limits.api.allows(token_hash(token)):
        raise HTTPException(429, "Too many requests")
    row = db.scalar(select(ApiToken).where(ApiToken.token_hash == token_hash(token)))
    now = utcnow()
    if row is None or (row.expires_at is not None and row.expires_at < now) or row.user.is_locked:
        raise HTTPException(401, "The token is not valid", headers={"WWW-Authenticate": "Bearer"})
    if row.last_used_at is None or now - row.last_used_at > timedelta(minutes=1):
        row.last_used_at = now
        db.commit()
    member_of = set(db.scalars(select(Membership.app_id).where(Membership.user_id == row.user_id)))
    return [app for app in row.apps if app.id in member_of]


TokenApps = Annotated[list[App], Depends(token_apps)]


@router.get("/apps")
def list_apps(apps: TokenApps) -> list[dict]:
    return [{"slug": app.slug, "name": app.name} for app in apps]

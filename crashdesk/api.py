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


def app_of(apps: list[App], slug: str) -> App:
    for app in apps:
        if app.slug == slug:
            return app
    raise HTTPException(404, "No such app for this token")


@router.get("/apps/{slug}/problems")
def problems(apps: TokenApps, db: Db, slug: str, version: str = "", sort: str = "count", page: int = 0) -> dict:
    """Crash problems, 50 per page. sort: count (default), last or first."""
    from crashdesk.web.problems import PAGE, list_problems, problem_json

    rows, total = list_problems(db, app_of(apps, slug), version, sort, max(0, min(page, 10000)))
    return {"total": total, "page": page, "per_page": PAGE, "problems": [problem_json(row) for row in rows]}


@router.get("/apps/{slug}/problems/{problem_id}")
def problem(apps: TokenApps, db: Db, slug: str, problem_id: int) -> dict:
    from crashdesk.web.problems import find_problem, problem_json, problem_reports, report_json

    found = find_problem(db, app_of(apps, slug), problem_id)
    return problem_json(found) | {"reports": [report_json(report) for report in problem_reports(db, found)]}


@router.get("/apps/{slug}/problems/{problem_id}/download")
def problem_download(apps: TokenApps, db: Db, slug: str, problem_id: int):
    from crashdesk.web.problems import attachment, find_problem, problem_reports, problem_zip

    app = app_of(apps, slug)
    found = find_problem(db, app, problem_id)
    name = f"{slug}-{found.version}-{found.fingerprint}.zip"
    return attachment(problem_zip(app, found, problem_reports(db, found)), "application/zip", name)


@router.get("/apps/{slug}/logs")
def log_lines(request: Request, apps: TokenApps, db: Db, slug: str, before: str = "") -> dict:
    """Log lines, newest first, 100 per page; the same filters as the web page (level, range, version, session,
    install, field=key=value, q). `next` is the `before` of the next page."""
    from crashdesk.web.logviews import Filters, entry_json, page_of

    entries, following = page_of(db, app_of(apps, slug), Filters.from_query(request), before)
    return {"entries": [entry_json(entry) for entry in entries], "next": following or None}


@router.get("/apps/{slug}/logfiles")
def log_files(apps: TokenApps, db: Db, slug: str) -> list[dict]:
    from crashdesk.models import LogFile

    app = app_of(apps, slug)
    rows = db.execute(
        select(LogFile.id, LogFile.name, LogFile.received_at, LogFile.version, LogFile.system, LogFile.size)
        .where(LogFile.app_id == app.id)
        .order_by(LogFile.received_at.desc())
        .limit(500)
    ).all()
    return [row._asdict() | {"received_at": row.received_at.isoformat()} for row in rows]


@router.get("/apps/{slug}/logfiles/{file_id}")
def log_file(apps: TokenApps, db: Db, slug: str, file_id: int):
    from fastapi.responses import Response

    from crashdesk.logs import file_text
    from crashdesk.web.logviews import find_file

    row = find_file(db, app_of(apps, slug), file_id)
    return Response(file_text(row).encode(), media_type="text/plain; charset=utf-8")

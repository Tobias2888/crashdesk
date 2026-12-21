"""Where apps send to. Answers are kept exactly as the old server gave them, because released apps act on them:
2xx = stored, 400/413/422 = refused for good (the app deletes the report), anything else = try again later."""

import re

from fastapi import APIRouter, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from crashdesk import crashes
from crashdesk.models import App
from crashdesk.ratelimit import RateLimit

CRASHES_PER_HOUR = 10

router = APIRouter()


def client_address(request: Request) -> str:
    if request.app.state.settings.behind_proxy:
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        if forwarded:
            return forwarded
    return request.client.host if request.client else ""


async def read_body(request: Request, limit: int, content_type: str) -> bytes | Response:
    """The body, or the answer that refuses it. Only a plain Content-Length is accepted, so that nobody can stream
    endless data."""
    length = request.headers.get("content-length", "")
    if not re.fullmatch(r"\d{1,9}", length) or "transfer-encoding" in request.headers:
        return Response(status_code=400)
    if int(length) > limit:
        return Response(status_code=413)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != content_type:
        return Response(status_code=400)
    body = await request.body()
    if len(body) != int(length):
        return Response(status_code=400)
    return body


def find_app(request: Request, key: str) -> App | None:
    with request.app.state.db.sessions() as session:
        return session.scalar(select(App).where(App.key == key))


def find_app_by_slug(request: Request, slug: str) -> App | None:
    with request.app.state.db.sessions() as session:
        return session.scalar(select(App).where(App.slug == slug))


async def receive_crash(request: Request, app: App | None) -> Response:
    if app is None:
        return Response(status_code=404)
    body = await read_body(request, crashes.MAX_BODY, "application/json")
    if isinstance(body, Response):
        return body
    limit: RateLimit = request.app.state.crash_limit
    if not limit.allows(str(app.id), client_address(request)):
        return Response(status_code=429)
    try:
        report = crashes.check_report(body, app.frame_marker)
    except crashes.InvalidReport:
        return Response(status_code=422)

    def save() -> bool:
        with request.app.state.db.sessions() as session:
            return crashes.store(session, app, report)

    return Response(status_code=204 if await run_in_threadpool(save) else 503)


@router.post("/v1/apps/{key}/crash")
async def crash(key: str, request: Request) -> Response:
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", key):
        return Response(status_code=404)
    return await receive_crash(request, await run_in_threadpool(find_app, request, key))


@router.post("/v1/crash")
async def legacy_crash(request: Request) -> Response:
    """Builds made for the old single-app server post here; LEGACY_CRASH_APP says which app they are."""
    slug = request.app.state.settings.legacy_crash_app
    if not slug:
        return Response(status_code=404)
    return await receive_crash(request, await run_in_threadpool(find_app_by_slug, request, slug))

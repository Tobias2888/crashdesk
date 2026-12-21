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
            stored = crashes.store(session, app, report)
        if stored is not None:
            request.app.state.after_crash(app, stored)
        return stored is not None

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


# ---- logs ----------------------------------------------------------------------------------------------------------


async def app_for_key(request: Request, key: str) -> App | None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", key):
        return None
    return await run_in_threadpool(find_app, request, key)


@router.post("/v1/apps/{key}/logs")
async def logs(key: str, request: Request) -> Response:
    """A batch of log lines (JSON). 204 when stored, 429 over a limit (try again later)."""
    from crashdesk import logs as log_intake

    app = await app_for_key(request, key)
    if app is None:
        return Response(status_code=404)
    body = await read_body(request, log_intake.MAX_BODY, "application/json")
    if isinstance(body, Response):
        return body
    if not request.app.state.limits.log_sender.allows(str(app.id), client_address(request)):
        return Response(status_code=429)
    try:
        batch = log_intake.check_batch(body)
    except log_intake.InvalidLogs:
        return Response(status_code=422)
    if not request.app.state.log_budget.take(app, len(batch.entries)):
        return Response(status_code=429, headers={"Retry-After": "60"})

    def save() -> bool:
        received = log_intake.utcnow()
        log_intake.ensure_partition(request.app.state.db.engine, received.date())
        with request.app.state.db.sessions() as session:
            if not log_intake.take_bytes(session, app, len(body), len(batch.entries)):
                return False
            log_intake.store_batch(session, app, batch, received)
            session.commit()
        request.app.state.after_logs(app, batch)
        return True

    return Response(status_code=204) if await run_in_threadpool(save) else Response(status_code=429)


@router.post("/v1/apps/{key}/logfile")
async def logfile(key: str, request: Request, version: str = "", system: str = "", install: str = "", name: str = ""):
    """A whole log file as text/plain (UTF-8, up to 2 MB); facts about it in the query string."""
    from crashdesk import logs as log_intake

    app = await app_for_key(request, key)
    if app is None:
        return Response(status_code=404)
    body = await read_body(request, log_intake.MAX_FILE, "text/plain")
    if isinstance(body, Response):
        return body
    if not request.app.state.limits.log_files.allows(str(app.id), client_address(request)):
        return Response(status_code=429)
    meta = {"version": version, "system": system, "install": install}
    try:
        for name_, pattern, limit in (("version", log_intake.VERSION, 32), ("system", None, 300),
                                      ("install", log_intake.IDENTIFIER, 64)):  # fmt: skip
            log_intake.optional(meta, name_, pattern, limit)
        if len(name) > 100:
            raise log_intake.InvalidLogs("name")
        body.decode("utf-8")
    except (log_intake.InvalidLogs, UnicodeDecodeError):
        return Response(status_code=422)

    def save() -> bool:
        with request.app.state.db.sessions() as session:
            if not log_intake.take_bytes(session, app, len(body), 0):
                return False
            log_intake.store_file(session, app, body, name, version, system, install)
            session.commit()
        return True

    return Response(status_code=204) if await run_in_threadpool(save) else Response(status_code=429)

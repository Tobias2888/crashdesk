"""Log viewer: filter and search log lines, look at one run, download, delete; log files an app sent."""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import Select, delete, func, select, tuple_
from sqlalchemy.orm import Session

from crashdesk import logs
from crashdesk.db import utcnow
from crashdesk.models import App, LogEntry, LogFile
from crashdesk.web.apps import membership
from crashdesk.web.core import Db, FullSession, audit, check_csrf, redirect, render, require_confirmation

PAGE = 100
RUN_LIMIT = 2000
DOWNLOAD_LIMIT = 200_000
RANGES = {"1h": timedelta(hours=1), "24h": timedelta(days=1), "7d": timedelta(days=7), "30d": timedelta(days=30),
          "all": timedelta(days=3660)}  # fmt: skip

router = APIRouter()
Csrf = Depends(check_csrf)


@dataclass
class Filters:
    level: int = 0
    version: str = ""
    range: str = "24h"
    session: str = ""
    install: str = ""
    field: str = ""  # key=value
    q: str = ""

    @classmethod
    def from_query(cls, request: Request) -> "Filters":
        params = request.query_params
        level = params.get("level", "")
        return cls(
            level=logs.LEVELS.get(level, int(level) if level.isdigit() and int(level) <= 100 else 0),
            version=params.get("version", "")[:32],
            range=params.get("range", "24h") if params.get("range") in RANGES else "24h",
            session=params.get("session", "")[:64],
            install=params.get("install", "")[:64],
            field=params.get("field", "")[:600],
            q=params.get("q", "")[:200],
        )

    def query_string(self, **changes) -> str:
        from urllib.parse import urlencode

        values = {"level": logs.level_name(self.level) if self.level else "", "version": self.version,
                  "range": self.range, "session": self.session, "install": self.install, "field": self.field,
                  "q": self.q} | changes  # fmt: skip
        return urlencode({key: value for key, value in values.items() if value})

    def apply(self, query: Select, app: App, now: datetime | None = None) -> Select:
        now = now or utcnow()
        query = query.where(LogEntry.app_id == app.id, LogEntry.received_at >= now - RANGES[self.range])
        if self.level:
            query = query.where(LogEntry.level >= self.level)
        if self.version:
            query = query.where(LogEntry.version == self.version)
        if self.session:
            query = query.where(LogEntry.session == self.session)
        if self.install:
            query = query.where(LogEntry.install == self.install)
        if "=" in self.field:
            key, value = self.field.split("=", 1)
            query = query.where(LogEntry.fields.contains({key.strip(): value.strip()}))
        if self.q.strip():
            query = query.where(
                func.to_tsvector("simple", LogEntry.message).op("@@")(func.websearch_to_tsquery("simple", self.q))
            )
        return query


def entry_json(entry: LogEntry) -> dict:
    return {
        "id": entry.id,
        "time": entry.logged_at.isoformat(),
        "received": entry.received_at.isoformat(),
        "level": logs.level_name(entry.level),
        "logger": entry.logger,
        "message": entry.message,
        "fields": entry.fields,
        "version": entry.version,
        "system": entry.system,
        "install": entry.install,
        "session": entry.session,
    }


def entry_text(entry: LogEntry) -> str:
    fields = " ".join(f"{key}={value}" for key, value in entry.fields.items())
    head = f"{entry.logged_at:%Y-%m-%d %H:%M:%S.%f}"[:-3] + f" {logs.level_name(entry.level).upper():8} "
    return head + (f"[{entry.logger}] " if entry.logger else "") + entry.message + (f"  {fields}" if fields else "")


def parse_cursor(value: str) -> tuple[datetime, int] | None:
    """Pages go by (arrival time, id), so new lines do not shift them."""
    try:
        moment, _, number = value.rpartition("_")
        return datetime.fromisoformat(moment).astimezone(UTC), int(number)
    except ValueError:
        return None


def page_of(db: Session, app: App, filters: Filters, before: str = "") -> tuple[list[LogEntry], str]:
    query = filters.apply(select(LogEntry), app)
    if cursor := parse_cursor(before):
        query = query.where(tuple_(LogEntry.received_at, LogEntry.id) < tuple_(*cursor))
    rows = list(db.scalars(query.order_by(LogEntry.received_at.desc(), LogEntry.id.desc()).limit(PAGE + 1)))
    following = ""
    if len(rows) > PAGE:
        rows = rows[:PAGE]
        following = f"{rows[-1].received_at.isoformat()}_{rows[-1].id}"
    return rows, following


def stream(db_factory, app: App, filters: Filters, kind: str) -> Iterator[bytes]:
    with db_factory() as db:
        query = filters.apply(select(LogEntry), app).order_by(LogEntry.received_at, LogEntry.id).limit(DOWNLOAD_LIMIT)
        for entry in db.scalars(query.execution_options(yield_per=2000)):
            line = json.dumps(entry_json(entry), ensure_ascii=False) if kind == "jsonl" else entry_text(entry)
            yield (line + "\n").encode()


@router.get("/apps/{slug}/logs")
def log_page(request: Request, db: Db, session: FullSession, slug: str, before: str = "", done: str = ""):
    member = membership(db, session.user, slug)
    filters = Filters.from_query(request)
    entries, following = page_of(db, member.app, filters, before)
    versions = db.scalars(
        select(LogEntry.version)
        .where(LogEntry.app_id == member.app_id, LogEntry.received_at >= utcnow() - timedelta(days=30))
        .distinct()
        .limit(50)
    ).all()
    return render(request, "apps/logs.html", app=member.app, member=member, entries=entries, following=following,
                  filters=filters, versions=sorted(filter(None, versions), reverse=True), level_name=logs.level_name,
                  levels=["debug", "info", "warning", "error", "critical"], ranges=list(RANGES), done=done)  # fmt: skip


@router.get("/apps/{slug}/logs/run")
def run_page(request: Request, db: Db, session: FullSession, slug: str, session_id: str = "", around: int = 0):
    """All lines of one run (session) in the order the app wrote them, with one line marked."""
    member = membership(db, session.user, slug)
    if not session_id:
        raise HTTPException(404)
    entries = list(
        db.scalars(
            select(LogEntry)
            .where(LogEntry.app_id == member.app_id, LogEntry.session == session_id[:64])
            .order_by(LogEntry.logged_at, LogEntry.id)
            .limit(RUN_LIMIT)
        )
    )
    return render(request, "apps/run.html", app=member.app, entries=entries, session_id=session_id, around=around,
                  level_name=logs.level_name, limit=RUN_LIMIT)  # fmt: skip


@router.get("/apps/{slug}/logs/download")
def log_download(request: Request, db: Db, session: FullSession, slug: str, format: str = "jsonl"):
    member = membership(db, session.user, slug)
    kind = "txt" if format == "txt" else "jsonl"
    filters = Filters.from_query(request)
    name = f"{slug}-logs-{utcnow():%Y%m%d-%H%M}.{kind}"
    return StreamingResponse(
        stream(request.app.state.db.sessions, member.app, filters, kind),
        media_type="text/plain; charset=utf-8" if kind == "txt" else "application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.post("/apps/{slug}/logs/delete", dependencies=[Csrf])
def log_delete(request: Request, db: Db, session: FullSession, slug: str):
    """Deletes the lines the current filter shows (owners only, with a fresh confirmation)."""
    member = membership(db, session.user, slug, owner=True)
    require_confirmation(request, session)
    filters = Filters.from_query(request)
    matching = filters.apply(select(LogEntry.id, LogEntry.received_at), member.app).subquery()
    deleted = db.execute(
        delete(LogEntry).where(
            tuple_(LogEntry.id, LogEntry.received_at).in_(select(matching.c.id, matching.c.received_at))
        )
    ).rowcount
    audit(db, "log lines deleted", session.user, details=f"{slug}: {deleted} ({filters.query_string()})")
    db.commit()
    return redirect(f"/apps/{slug}/logs?done=logs-deleted")


# ---- log files -----------------------------------------------------------------------------------------------------


def find_file(db: Session, app: App, file_id: int) -> LogFile:
    row = db.get(LogFile, file_id)
    if row is None or row.app_id != app.id:
        raise HTTPException(404)
    return row


@router.get("/apps/{slug}/logfiles")
def files_page(request: Request, db: Db, session: FullSession, slug: str, done: str = ""):
    member = membership(db, session.user, slug)
    files = db.execute(
        select(
            LogFile.id,
            LogFile.name,
            LogFile.received_at,
            LogFile.version,
            LogFile.system,
            LogFile.install,
            LogFile.size,
        )  # fmt: skip
        .where(LogFile.app_id == member.app_id)
        .order_by(LogFile.received_at.desc())
        .limit(500)
    ).all()
    return render(request, "apps/logfiles.html", app=member.app, member=member, files=files, done=done)


@router.get("/apps/{slug}/logfiles/{file_id}")
def file_page(request: Request, db: Db, session: FullSession, slug: str, file_id: int):
    member = membership(db, session.user, slug)
    row = find_file(db, member.app, file_id)
    return render(request, "apps/logfile.html", app=member.app, member=member, file=row, content=logs.file_text(row))


@router.get("/apps/{slug}/logfiles/{file_id}/download")
def file_download(db: Db, session: FullSession, slug: str, file_id: int):
    member = membership(db, session.user, slug)
    row = find_file(db, member.app, file_id)
    # The name comes from the app: only safe characters go into the header
    name = re.sub(r"[^\w.\-]", "_", row.name, flags=re.ASCII)[:80].strip("._") or f"log-{row.id}.txt"
    return Response(logs.file_text(row).encode(), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})  # fmt: skip


@router.post("/apps/{slug}/logfiles/{file_id}/delete", dependencies=[Csrf])
def file_delete(db: Db, session: FullSession, slug: str, file_id: int):
    member = membership(db, session.user, slug, owner=True)
    row = find_file(db, member.app, file_id)
    audit(db, "log file deleted", session.user, details=f"{slug}: {row.name or row.id}")
    db.delete(row)
    db.commit()
    return redirect(f"/apps/{slug}/logfiles?done=file-deleted")

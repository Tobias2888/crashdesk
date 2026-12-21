"""Crash reports: the checks, grouping into problems and storage.

The request format is the one SYNTRA has always sent (format 1). It is strict on purpose: the apps are open source, so
anyone can send a report by hand, and all they may leave behind is a small, harmless text.
"""

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, literal_column, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from crashdesk.db import utcnow
from crashdesk.models import App, CrashReport, Problem

MAX_BODY = 32 * 1024
MAX_FRAMES = 64
MAX_PER_PROBLEM = 50
MAX_PROBLEMS_PER_APP = 2000

FIELDS = {"format", "id", "version", "system", "seconds", "reason", "message", "stack"}
VERSION = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}")
REASON = re.compile(r"SIG[A-Z]{2,6}|0x[0-9a-f]{8}|exception|terminate|signal")
FRAME = re.compile(r"[\w .+\-~:<>,*&()\[\]/@$]{1,300}")
ADDRESS = re.compile(r"\+?0x[0-9a-f]+")


class InvalidReport(ValueError):
    pass


@dataclass(frozen=True)
class Report:
    id: uuid.UUID
    version: str
    system: str
    seconds: int
    reason: str
    message: str
    stack: list[str]


def _text(report: dict, name: str, limit: int) -> str:
    value = report[name]
    if not isinstance(value, str) or len(value) > limit:
        raise InvalidReport(name)
    return "".join(character if character.isprintable() else " " for character in value)


def check_report(body: bytes, frame_marker: str) -> Report:
    try:
        report = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise InvalidReport("json") from error
    if not isinstance(report, dict) or set(report) != FIELDS:
        raise InvalidReport("fields")
    if type(report["format"]) is not int or report["format"] != 1:
        raise InvalidReport("format")
    if type(report["seconds"]) is not int or not 0 <= report["seconds"] <= 366 * 86400:
        raise InvalidReport("seconds")

    try:
        report_id = uuid.UUID(_text(report, "id", 36))
    except ValueError as error:
        raise InvalidReport("id") from error

    version = _text(report, "version", 11)
    reason = _text(report, "reason", 16)
    stack = report["stack"]
    if not VERSION.fullmatch(version) or not REASON.fullmatch(reason):
        raise InvalidReport("version or reason")
    if not isinstance(stack, list) or not 1 <= len(stack) <= MAX_FRAMES:
        raise InvalidReport("stack")
    if not all(isinstance(frame, str) and FRAME.fullmatch(frame) for frame in stack):
        raise InvalidReport("frame")
    marker = frame_marker.lower()
    if not any(marker in frame.lower() for frame in stack):
        raise InvalidReport("no frame of the app")

    return Report(
        id=report_id,
        version=version,
        system=_text(report, "system", 300),
        seconds=report["seconds"],
        reason=reason,
        message=_text(report, "message", 300),
        stack=stack,
    )


def fingerprint(report: Report, frame_marker: str) -> str:
    """Same version, reason and top frames = same problem. Addresses in other libraries differ from system to system,
    so only the app's own frames keep theirs."""
    marker = frame_marker.lower()
    frames = [frame if marker in frame.lower() else ADDRESS.sub("", frame) for frame in report.stack]
    key = "\n".join([report.version, report.reason, *frames[:12]])
    return hashlib.sha256(key.encode()).hexdigest()[:16]


FUNCTION = re.compile(r"\(([^()+]+)\+0x[0-9a-f]+\)")


def signature(report: Report, frame_marker: str) -> str:
    """The same crash in any version: reason and top frames by function name. Builds without symbols only have
    addresses, which change with every build; then there is no signature ('')."""
    marker = frame_marker.lower()
    frames = []
    named = False
    for frame in report.stack[:12]:
        if marker in frame.lower():
            name = FUNCTION.search(frame)
            if name is None:
                frames.append("?")
                continue
            named = True
            frames.append(name.group(1))
        else:
            frames.append(ADDRESS.sub("", frame))
    if not named:
        return ""
    return hashlib.sha256("\n".join([report.reason, *frames]).encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Stored:
    problem_id: int
    is_new_problem: bool


def top_frame(report: Report, frame_marker: str) -> str:
    marker = frame_marker.lower()
    return next((frame for frame in report.stack if marker in frame.lower()), report.stack[0])


def store(session: Session, app: App, report: Report, received: datetime | None = None) -> Stored | None:
    """None if the app has too many problems already (the caller answers 503, so the app tries again later)."""
    key = fingerprint(report, app.frame_marker)
    now = received or utcnow()
    known = session.scalar(
        select(Problem.id).where(
            Problem.app_id == app.id, Problem.version == report.version, Problem.fingerprint == key
        )
    )
    if known is None:
        problems = session.scalar(select(func.count()).select_from(Problem).where(Problem.app_id == app.id))
        if problems >= MAX_PROBLEMS_PER_APP:
            return None

    sent_before = session.scalar(
        select(CrashReport.problem_id).where(CrashReport.app_id == app.id, CrashReport.report_id == report.id)
    )
    if sent_before is not None:
        return Stored(sent_before, False)  # sent twice: the app did not get the first answer

    problem_id, is_new = session.execute(
        insert(Problem)
        .values(
            app_id=app.id,
            version=report.version,
            fingerprint=key,
            reason=report.reason,
            message=report.message,
            top_frame=top_frame(report, app.frame_marker),
            signature=signature(report, app.frame_marker),
            count=1,
            first_seen=now,
            last_seen=now,
        )
        .on_conflict_do_update(
            index_elements=[Problem.app_id, Problem.version, Problem.fingerprint],
            set_={
                "count": Problem.count + 1,
                "first_seen": func.least(Problem.first_seen, now),
                "last_seen": func.greatest(Problem.last_seen, now),
                "message": report.message,
            },
        )
        .returning(Problem.id, literal_column("xmax = 0"))  # xmax is 0 for a new row
    ).one()
    stored = session.scalar(select(func.count()).select_from(CrashReport).where(CrashReport.problem_id == problem_id))
    if stored < MAX_PER_PROBLEM:
        session.execute(
            insert(CrashReport)
            .values(
                app_id=app.id,
                problem_id=problem_id,
                report_id=report.id,
                version=report.version,
                system=report.system,
                seconds=report.seconds,
                reason=report.reason,
                message=report.message,
                stack=report.stack,
                received_at=now,
            )
            .on_conflict_do_nothing(index_elements=[CrashReport.app_id, CrashReport.report_id])
        )
    session.commit()
    return Stored(problem_id, bool(is_new))

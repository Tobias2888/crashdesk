"""Hourly housekeeping: data past each app's retention, old partitions, expired logins and links.
Runs in the server (a background thread) and as `crashdesk maintenance`. A PostgreSQL advisory lock makes sure that
only one process does it at a time."""

import logging
import re
import threading
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.orm import Session

from crashdesk import logs
from crashdesk.db import utcnow
from crashdesk.models import App, AppUsage, Challenge, CrashReport, EmailToken, Invite, LogEntry, LogFile, Problem

log = logging.getLogger("crashdesk.maintenance")
LOCK_ID = 7_301_552_001  # any number, the same in every process
INTERVAL = 3600
PARTITION = re.compile(r"log_entries_p(\d{8})")


@dataclass
class Report:
    crash_reports: int = 0
    problems: int = 0
    log_entries: int = 0
    log_files: int = 0
    partitions_dropped: int = 0


def partitions(session: Session) -> dict[date, str]:
    rows = session.execute(
        text(
            "SELECT child.relname FROM pg_inherits JOIN pg_class parent ON parent.oid = inhparent "
            "JOIN pg_class child ON child.oid = inhrelid WHERE parent.relname = 'log_entries'"
        )
    ).scalars()
    found = {}
    for name in rows:
        if match := PARTITION.fullmatch(name):
            found[datetime.strptime(match.group(1), "%Y%m%d").date()] = name
    return found


def run(engine: Engine, now: datetime | None = None) -> Report | None:
    """None if another process is doing it right now."""
    now = now or utcnow()
    report = Report()
    with Session(engine) as session:
        if not session.scalar(text("SELECT pg_try_advisory_lock(:id)"), {"id": LOCK_ID}):
            return None
        try:
            for day in (now.date() + timedelta(days=offset) for offset in range(0, 3)):
                logs.ensure_partition(engine, day)

            for app in session.scalars(select(App)):
                before = now - timedelta(days=app.retention_days)
                report.crash_reports += session.execute(
                    delete(CrashReport).where(CrashReport.app_id == app.id, CrashReport.received_at < before)
                ).rowcount
                report.problems += session.execute(
                    delete(Problem).where(Problem.app_id == app.id, Problem.last_seen < before)
                ).rowcount
                report.log_entries += session.execute(
                    delete(LogEntry).where(LogEntry.app_id == app.id, LogEntry.received_at < before)
                ).rowcount
                report.log_files += session.execute(
                    delete(LogFile).where(LogFile.app_id == app.id, LogFile.received_at < before)
                ).rowcount
            session.execute(delete(AppUsage).where(AppUsage.day < now.date() - timedelta(days=31)))
            session.execute(delete(Challenge).where(Challenge.expires_at < now))
            session.execute(delete(EmailToken).where(EmailToken.expires_at < now - timedelta(days=1)))
            session.execute(delete(Invite).where(Invite.expires_at < now - timedelta(days=30)))
            session.execute(
                text("DELETE FROM web_sessions WHERE last_seen_at < :limit"), {"limit": now - timedelta(days=31)}
            )
            session.commit()

            # Whole days older than every app's retention go at once
            longest = session.scalar(select(func.max(App.retention_days))) or 0
            oldest_needed = now.date() - timedelta(days=longest + 1)
            for day, name in partitions(session).items():
                if day < oldest_needed:
                    session.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
                    report.partitions_dropped += 1
            session.commit()
            logs.forget_partitions()  # the next insert checks again
        finally:
            session.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": LOCK_ID})
            session.commit()
    return report


class Housekeeper:
    """Runs `run` now and then every hour until stopped."""

    def __init__(self, engine: Engine, first_delay: float = 10):
        self.engine = engine
        self.first_delay = first_delay
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._loop, name="maintenance", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stopping.set()
        self.thread.join(timeout=10)

    def _loop(self) -> None:
        delay = self.first_delay
        while not self.stopping.wait(delay):
            delay = INTERVAL
            try:
                result = run(self.engine)
                if result is not None:
                    log.info("Maintenance: %s", result)
            except Exception:
                log.exception("Maintenance failed; trying again in an hour")

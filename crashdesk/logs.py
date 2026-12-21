"""Normal logs: line by line (`POST /v1/apps/<key>/logs`) or as a whole file (`POST /v1/apps/<key>/logfile`).

Everything an app sends is untrusted: sizes are limited, texts are cleaned, and each app has its own limits per
minute and per day, so that a chatty or misused app cannot fill the database."""

import gzip
import json
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import Engine, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from crashdesk.db import utcnow
from crashdesk.models import App, AppUsage, LogEntry, LogFile

MAX_BODY = 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_ENTRIES = 500
MAX_MESSAGE = 8000
MAX_FIELDS = 20
MAX_FIELD_VALUE = 500

LEVELS = {"trace": 5, "debug": 10, "info": 20, "notice": 25, "warning": 30, "warn": 30, "error": 40, "critical": 50,
          "fatal": 50}  # fmt: skip
LEVEL_NAMES = {5: "trace", 10: "debug", 20: "info", 25: "notice", 30: "warning", 40: "error", 50: "critical"}
VERSION = re.compile(r"[\w.+\-]{1,32}")
IDENTIFIER = re.compile(r"[\w.:\-]{1,64}")
FIELD_KEY = re.compile(r"[\w.\-]{1,50}")
BATCH_KEYS = {"version", "system", "install", "session", "entries"}
ENTRY_KEYS = {"time", "level", "message", "logger", "fields"}


class InvalidLogs(ValueError):
    pass


def level_name(level: int) -> str:
    return LEVEL_NAMES.get(level) or LEVEL_NAMES[max((known for known in LEVEL_NAMES if known <= level), default=5)]


def clean(text_: str, limit: int, lines: bool = False) -> str:
    """Printable characters only (and line breaks/tabs where wanted), cut to the limit."""
    kept = "".join(
        character if character.isprintable() or (lines and character in "\n\t") else " " for character in text_
    )
    return kept if len(kept) <= limit else kept[: limit - 1] + "…"


def parse_level(value: object) -> int:
    if isinstance(value, bool):
        raise InvalidLogs("level")
    if isinstance(value, int) and 0 <= value <= 100:
        return value
    if isinstance(value, str) and value.lower() in LEVELS:
        return LEVELS[value.lower()]
    raise InvalidLogs("level")


def parse_time(value: object, now: datetime) -> datetime:
    """The app's clock: an ISO 8601 text or seconds since 1970. Times far off are replaced by the arrival time."""
    if value is None:
        return now
    if isinstance(value, bool):
        raise InvalidLogs("time")
    if isinstance(value, int | float):
        try:
            moment = datetime.fromtimestamp(value, UTC)
        except (OverflowError, OSError, ValueError) as error:
            raise InvalidLogs("time") from error
    elif isinstance(value, str) and len(value) <= 40:
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise InvalidLogs("time") from error
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
    else:
        raise InvalidLogs("time")
    if not now - timedelta(days=30) <= moment <= now + timedelta(days=1):
        return now
    return moment


def optional(batch: dict, name: str, pattern: re.Pattern | None, limit: int) -> str:
    value = batch.get(name, "")
    if not isinstance(value, str) or len(value) > limit:
        raise InvalidLogs(name)
    if value and pattern is not None and not pattern.fullmatch(value):
        raise InvalidLogs(name)
    return clean(value, limit)


def parse_fields(value: object) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > MAX_FIELDS:
        raise InvalidLogs("fields")
    fields = {}
    for key, item in value.items():
        if not FIELD_KEY.fullmatch(key):
            raise InvalidLogs("field name")
        if isinstance(item, dict | list):
            raise InvalidLogs("field value")
        fields[key] = clean("" if item is None else json.dumps(item) if isinstance(item, bool) else str(item),
                            MAX_FIELD_VALUE)  # fmt: skip
    return fields


@dataclass
class Batch:
    version: str
    system: str
    install: str
    session: str
    entries: list[dict] = field(default_factory=list)


def check_batch(body: bytes, now: datetime | None = None) -> Batch:
    now = now or utcnow()
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise InvalidLogs("json") from error
    if not isinstance(data, dict) or not set(data) <= BATCH_KEYS or "entries" not in data:
        raise InvalidLogs("fields")
    entries = data["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
        raise InvalidLogs("entries")
    batch = Batch(
        version=optional(data, "version", VERSION, 32),
        system=optional(data, "system", None, 300),
        install=optional(data, "install", IDENTIFIER, 64),
        session=optional(data, "session", IDENTIFIER, 64),
    )
    for entry in entries:
        if not isinstance(entry, dict) or not set(entry) <= ENTRY_KEYS or "message" not in entry:
            raise InvalidLogs("entry")
        message, logger = entry["message"], entry.get("logger", "")
        if not isinstance(message, str) or not isinstance(logger, str):
            raise InvalidLogs("message or logger")
        batch.entries.append(
            {
                "logged_at": parse_time(entry.get("time"), now),
                "level": parse_level(entry.get("level", "info")),
                "message": clean(message, MAX_MESSAGE, lines=True),
                "logger": clean(logger, 100),
                "fields": parse_fields(entry.get("fields")),
            }
        )
    return batch


# ---- limits --------------------------------------------------------------------------------------------------------


class EntryBudget:
    """Entries per app and minute (in memory, like the other limits)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.windows: dict[int, tuple[float, int]] = {}

    def take(self, app: App, count: int, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self.lock:
            start, used = self.windows.get(app.id, (now, 0))
            if now - start >= 60:
                start, used = now, 0
            if used + count > app.log_entries_per_minute:
                self.windows[app.id] = (start, used)
                return False
            self.windows[app.id] = (start, used + count)
            return True


def take_bytes(session: Session, app: App, size: int, entries: int) -> bool:
    """Counts what arrived today; False (and nothing counted) if it would pass the app's daily limit."""
    today = utcnow().date()
    statement = (
        insert(AppUsage)
        .values(app_id=app.id, day=today, bytes=size, entries=entries)
        .on_conflict_do_update(
            index_elements=[AppUsage.app_id, AppUsage.day],
            set_={"bytes": AppUsage.bytes + size, "entries": AppUsage.entries + entries},
            where=AppUsage.bytes + size <= app.log_bytes_per_day,
        )
        .returning(AppUsage.bytes)
    )
    if size > app.log_bytes_per_day:
        return False
    return session.execute(statement).first() is not None


# ---- partitions ----------------------------------------------------------------------------------------------------

_known_partitions: set[date] = set()
_partition_lock = threading.Lock()


def partition_name(day: date) -> str:
    return f"log_entries_p{day:%Y%m%d}"


def ensure_partition(engine: Engine, day: date) -> None:
    """The partition for a day, made when first needed (and ahead of time by the maintenance)."""
    if day in _known_partitions:
        return
    with _partition_lock:
        if day in _known_partitions:
            return
        for attempt in range(3):
            try:
                with engine.begin() as connection:
                    connection.execute(
                        text(
                            f"CREATE TABLE IF NOT EXISTS {partition_name(day)} PARTITION OF log_entries "
                            f"FOR VALUES FROM ('{day.isoformat()}') TO ('{(day + timedelta(days=1)).isoformat()}')"
                        )
                    )
                break
            except DBAPIError:
                if attempt == 2:
                    raise  # another process may have made it at the same moment; then the next try finds it
        _known_partitions.add(day)


def forget_partitions() -> None:
    _known_partitions.clear()


def store_batch(session: Session, app: App, batch: Batch, received: datetime) -> int:
    """Stores the entries at or above the app's level; returns how many."""
    rows = [
        {
            "received_at": received,
            "app_id": app.id,
            "version": batch.version,
            "system": batch.system,
            "install": batch.install,
            "session": batch.session,
            **entry,
        }
        for entry in batch.entries
        if entry["level"] >= app.log_min_level
    ]
    if rows:
        session.execute(insert(LogEntry), rows)
    return len(rows)


def store_file(
    session: Session, app: App, content: bytes, name: str, version: str, system: str, install: str
) -> LogFile:
    row = LogFile(
        app_id=app.id,
        name=clean(name, 100),
        version=version,
        system=clean(system, 300),
        install=install,
        size=len(content),
        content=gzip.compress(content, compresslevel=6),
    )
    session.add(row)
    return row


def file_text(row: LogFile) -> str:
    return gzip.decompress(row.content).decode("utf-8", "replace")


def usage_today(session: Session, app: App) -> AppUsage | None:
    return session.get(AppUsage, (app.id, utcnow().date()))


def total_entries(session: Session, app: App) -> int:
    return session.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.app_id == app.id))

import gzip
import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update

from crashdesk import logs, maintenance
from crashdesk.db import Database, utcnow
from crashdesk.models import App, AppUsage, CrashReport, LogEntry, LogFile, Problem, WebSession
from tests.conftest import PASSWORD, Clock
from tests.helpers import Browser
from tests.test_accounts import secured_user
from tests.test_apps_and_tokens import new_token
from tests.test_crashes import make_report


def batch(*messages: str, **extra) -> dict:
    entries = [{"message": message, "level": "info"} for message in messages]
    return {"version": "1.2.0", "system": "Linux", "install": "inst-1", "session": "run-1", "entries": entries} | extra


def send(client: TestClient, key: str, body: object, content_type: str = "application/json") -> int:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return client.post(f"/v1/apps/{key}/logs", content=data, headers={"Content-Type": content_type}).status_code


def count(db: Database, table=LogEntry) -> int:
    with db.sessions() as session:
        return session.scalar(select(func.count()).select_from(table))


def change_app(db: Database, **values) -> None:
    with db.sessions() as session:
        session.execute(update(App).values(**values))
        session.commit()


def test_lines_are_stored_and_low_levels_dropped(client: TestClient, db: Database, app_row: App) -> None:
    body = batch("started")
    body["entries"] += [
        {"message": "noise", "level": "debug"},
        {"message": "disk full", "level": "error", "logger": "io", "fields": {"path": "/data", "free": 0, "ok": False},
         "time": "2026-12-21T10:00:00Z"},
    ]  # fmt: skip
    assert send(client, app_row.key, body) == 204
    with db.sessions() as session:
        rows = session.scalars(select(LogEntry).order_by(LogEntry.level)).all()
    assert [row.message for row in rows] == ["started", "disk full"]  # debug is below the app's level (info)
    assert rows[1].fields == {"path": "/data", "free": "0", "ok": "false"} and rows[1].logger == "io"
    assert rows[1].session == "run-1" and rows[1].install == "inst-1" and rows[1].version == "1.2.0"
    with db.sessions() as session:
        usage = session.scalar(select(AppUsage))
        assert usage.entries == 3 and usage.bytes > 0


@pytest.mark.parametrize(
    "body",
    [
        b"nope",
        [],
        {"entries": []},
        {"entries": [{"message": "x"}] * (logs.MAX_ENTRIES + 1)},
        {"entries": [{"message": 1}]},
        {"entries": [{"message": "x", "level": "loud"}]},
        {"entries": [{"message": "x", "extra": 1}]},
        {"entries": [{"message": "x", "fields": {"bad key!": "v"}}]},
        {"entries": [{"message": "x", "fields": {"k": {"nested": 1}}}]},
        {"entries": [{"message": "x", "fields": {f"k{i}": i for i in range(21)}}]},
        {"entries": [{"message": "x", "time": "yesterday"}]},
        {"entries": [{"message": "x"}], "session": "has spaces"},
        {"entries": [{"message": "x"}], "other": 1},
    ],
)
def test_wrong_batches_are_refused(client: TestClient, db: Database, app_row: App, body: object) -> None:
    assert send(client, app_row.key, body) == 422
    assert count(db) == 0


def test_size_type_and_key(client: TestClient, app_row: App) -> None:
    assert send(client, app_row.key, b"x" * (logs.MAX_BODY + 1)) == 413
    assert send(client, app_row.key, batch("x"), "text/plain") == 400
    assert send(client, "no-such-key-sixteen", batch("x")) == 404


def test_texts_are_cleaned_and_times_checked() -> None:
    now = utcnow()
    long = "a" * (logs.MAX_MESSAGE + 50)
    parsed = logs.check_batch(json.dumps({"entries": [
        {"message": "line\nnext\x07bell", "time": 0},
        {"message": long, "time": (now + timedelta(days=5)).isoformat()},
        {"message": "x", "time": now.timestamp() - 60, "level": 40},
    ]}).encode(), now)  # fmt: skip
    first, second, third = parsed.entries
    assert first["message"] == "line\nnext bell" and first["logged_at"] == now  # 1970 is far off
    assert len(second["message"]) == logs.MAX_MESSAGE and second["logged_at"] == now
    assert abs((third["logged_at"] - now).total_seconds() + 60) < 1 and third["level"] == 40


def test_limits_per_minute_and_per_day(client: TestClient, db: Database, app_row: App) -> None:
    change_app(db, log_entries_per_minute=5)
    with db.sessions() as session:
        app_row = session.get(App, app_row.id)
    assert send(client, app_row.key, batch(*["x"] * 5)) == 204
    assert send(client, app_row.key, batch("one more")) == 429
    client.app.state.log_budget.windows.clear()
    change_app(db, log_entries_per_minute=1000, log_bytes_per_day=600)
    assert send(client, app_row.key, batch("x" * 100)) == 204
    assert send(client, app_row.key, batch("y" * 400)) == 429
    assert count(db) == 6


def test_whole_log_files(client: TestClient, browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    browser.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    with db.sessions() as session:
        key = session.scalar(select(App.key))
    text_ = "line one\nline <b>two</b>\nümlaut\n"
    response = client.post(f"/v1/apps/{key}/logfile?version=1.0.0&name=../../evil%22name.log&install=i-1",
                           content=text_.encode(), headers={"Content-Type": "text/plain"})  # fmt: skip
    assert response.status_code == 204
    bad = client.post(f"/v1/apps/{key}/logfile", content=b"\xff\xfe", headers={"Content-Type": "text/plain"})
    assert bad.status_code == 422
    with db.sessions() as session:
        row = session.scalar(select(LogFile))
        assert gzip.decompress(row.content).decode() == text_ and row.size == len(text_.encode())
    page = browser.get(f"/apps/demo/logfiles/{row.id}").text
    assert "line &lt;b&gt;two&lt;/b&gt;" in page and "ümlaut" in page
    download = browser.get(f"/apps/demo/logfiles/{row.id}/download")
    assert download.text == text_
    assert download.headers["content-disposition"] == 'attachment; filename="evil_name.log"'
    assert "1.0.0" in browser.get("/apps/demo/logfiles").text


# ---- viewer --------------------------------------------------------------------------------------------------------


def demo_logs(browser: Browser, db: Database) -> str:
    browser.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    change_app(db, log_min_level=10)
    with db.sessions() as session:
        key = session.scalar(select(App.key))
    browser.client.app.state.log_budget.windows.clear()
    entries = [
        {"message": "app started", "level": "info", "time": "2026-12-21T10:00:00Z"},
        {"message": "loading <script>alert(1)</script> project", "level": "debug", "time": "2026-12-21T10:00:01Z"},
        {"message": "audio device lost", "level": "error", "fields": {"device": "usb"}, "time": "2026-12-21T10:00:02Z"},
    ]  # fmt: skip
    assert send(browser.client, key, {"version": "2.0.0", "session": "run-a", "entries": entries}) == 204
    other = [{"message": "other run started", "level": "warning"}]
    assert send(browser.client, key, {"version": "1.0.0", "session": "run-b", "entries": other}) == 204
    return key


def test_the_log_viewer_filters(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    demo_logs(browser, db)
    page = browser.get("/apps/demo/logs").text
    assert page.count('<div class="line') == 4
    assert "&lt;script&gt;" in page and "<script>alert" not in page
    assert browser.get("/apps/demo/logs?level=warning").text.count('<div class="line') == 2
    assert browser.get("/apps/demo/logs?q=device").text.count('<div class="line') == 1
    assert browser.get("/apps/demo/logs?q=started").text.count('<div class="line') == 2
    assert browser.get("/apps/demo/logs?field=device%3Dusb").text.count('<div class="line') == 1
    assert browser.get("/apps/demo/logs?version=1.0.0").text.count('<div class="line') == 1
    assert browser.get("/apps/demo/logs?session=run-a").text.count('<div class="line') == 3
    assert "No log lines for this filter" in browser.get("/apps/demo/logs?q=nothinglikethis").text


def test_one_run_in_order(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    demo_logs(browser, db)
    with db.sessions() as session:
        error_id = session.scalar(select(LogEntry.id).where(LogEntry.level == 40))
    page = browser.get(f"/apps/demo/logs/run?session_id=run-a&around={error_id}").text
    assert page.index("app started") < page.index("loading") < page.index("audio device lost")
    assert "other run" not in page and 'class="line level-error marked"' in page


def test_paging_downloads_and_delete(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    key = demo_logs(browser, db)
    change_app(db, log_entries_per_minute=10_000)
    browser.client.app.state.log_budget.windows.clear()
    assert send(browser.client, key, batch(*[f"line {i}" for i in range(150)])) == 204
    first = browser.get("/apps/demo/logs").text
    assert first.count('<div class="line') == 100 and "Older lines" in first
    older = browser.get("/apps/demo/logs?" + first.split('href="?', 1)[1].split('"', 1)[0].replace("&amp;", "&")).text
    assert older.count('<div class="line') == 54

    jsonl = browser.get("/apps/demo/logs/download?format=jsonl&session=run-a").text.splitlines()
    assert [json.loads(line)["message"] for line in jsonl][0] == "app started" and len(jsonl) == 3
    txt = browser.get("/apps/demo/logs/download?format=txt&level=error").text
    assert "ERROR" in txt and "audio device lost" in txt and "device=usb" in txt

    with db.sessions() as session:
        for row in session.scalars(select(WebSession)):
            row.confirmed_at = None
        session.commit()
    assert browser.post("/apps/demo/logs/delete?session=run-1").headers["location"].startswith("/account/confirm")
    browser.confirm(PASSWORD, secret, clock.tick())
    assert browser.post("/apps/demo/logs/delete?session=run-1").status_code == 303
    assert count(db) == 4


def test_api_reads_logs(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    key = demo_logs(browser, db)
    browser.client.post(f"/v1/apps/{key}/logfile?name=a.log", content=b"hello", headers={"Content-Type": "text/plain"})
    with db.sessions() as session:
        app_id = session.scalar(select(App.id))
    headers = {"Authorization": f"Bearer {new_token(browser, [app_id])}"}
    result = browser.client.get("/api/v1/apps/demo/logs?level=error", headers=headers).json()
    assert [entry["message"] for entry in result["entries"]] == ["audio device lost"] and result["next"] is None
    files = browser.client.get("/api/v1/apps/demo/logfiles", headers=headers).json()
    assert files[0]["name"] == "a.log"
    assert browser.client.get(f"/api/v1/apps/demo/logfiles/{files[0]['id']}", headers=headers).text == "hello"


# ---- maintenance ---------------------------------------------------------------------------------------------------


def test_maintenance_keeps_only_the_retention(client: TestClient, db: Database, app_row: App) -> None:
    body = json.dumps(make_report()).encode()
    client.post(f"/v1/apps/{app_row.key}/crash", content=body, headers={"Content-Type": "application/json"})
    assert send(client, app_row.key, batch("recent")) == 204
    client.post(f"/v1/apps/{app_row.key}/logfile", content=b"x", headers={"Content-Type": "text/plain"})
    old = utcnow() - timedelta(days=100)
    logs.ensure_partition(db.engine, old.date())
    with db.sessions() as session:
        session.add(LogEntry(app_id=app_row.id, received_at=old, logged_at=old, level=20, message="old"))
        session.execute(update(CrashReport).values(received_at=old))
        session.execute(update(Problem).values(last_seen=old))
        session.execute(update(LogFile).values(received_at=old))
        session.commit()

    result = maintenance.run(db.engine)
    assert result.crash_reports == 1 and result.problems == 1 and result.log_files == 1 and result.log_entries == 1
    assert count(db) == 1 and count(db, CrashReport) == 0
    with db.sessions() as session:
        days = maintenance.partitions(session)
    assert old.date() not in days  # older than every app's retention: dropped
    assert all(utcnow().date() + timedelta(days=offset) in days for offset in range(3))


def test_only_one_process_does_maintenance(db: Database) -> None:
    with db.engine.connect() as connection:
        connection.execute(text("SELECT pg_advisory_lock(:id)"), {"id": maintenance.LOCK_ID})
        assert maintenance.run(db.engine) is None
        connection.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": maintenance.LOCK_ID})
    assert maintenance.run(db.engine) is not None

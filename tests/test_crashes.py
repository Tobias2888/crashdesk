import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from crashdesk import crashes, ingest
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.main import create_app
from crashdesk.models import App, CrashReport, Problem


def make_report(**changes: object) -> dict:
    return {
        "format": 1,
        "id": str(uuid.uuid4()),
        "version": "0.2.0",
        "system": "Linux, 64 bit",
        "seconds": 12,
        "reason": "SIGSEGV",
        "message": "",
        "stack": ["SYNTRA(+0x1234)", "libc.so.6(abort+0xdf)"],
    } | changes


def post(client: TestClient, body: object, path: str, **headers: str) -> int:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return client.post(path, content=data, headers={"Content-Type": "application/json"} | headers).status_code


def count(db: Database, table=CrashReport) -> int:
    with db.sessions() as session:
        return session.scalar(select(func.count()).select_from(table))


def test_stores_a_report_once(client: TestClient, db: Database, app_row: App) -> None:
    report = make_report()
    path = f"/v1/apps/{app_row.key}/crash"
    assert post(client, report, path) == 204
    assert post(client, report, path) == 204
    assert count(db) == 1
    with db.sessions() as session:
        stored = session.scalar(select(CrashReport))
        assert stored.stack == report["stack"]
        assert str(stored.report_id) == report["id"]
        assert session.scalar(select(Problem.count)) == 1


@pytest.mark.parametrize(
    "body",
    [
        b"hello",
        b"\xff\xfe",
        [],
        make_report(extra="file"),
        make_report(format=True),
        make_report(id="../../etc/passwd"),
        make_report(version="0.2.0/.."),
        make_report(reason="hello"),
        make_report(stack=[]),
        make_report(stack=["libc.so.6(+0x1)"]),
        make_report(stack=["SYNTRA\n<script>"]),
        make_report(stack=["SYNTRA"] * 65),
        make_report(stack=[1]),
        make_report(seconds=-1),
    ],
)
def test_refuses_everything_else(body: object) -> None:
    with pytest.raises(crashes.InvalidReport):
        crashes.check_report(body if isinstance(body, bytes) else json.dumps(body).encode(), "SYNTRA")


def test_answers_like_the_old_server(client: TestClient, db: Database, app_row: App) -> None:
    path = f"/v1/apps/{app_row.key}/crash"
    assert post(client, b"hello", path) == 422
    assert post(client, b"x" * (crashes.MAX_BODY + 1), path) == 413
    assert post(client, make_report(), path, **{"Content-Type": "text/plain"}) == 400
    assert post(client, make_report(), "/v1/apps/unknown-key-of-sixteen/crash") == 404
    assert post(client, make_report(), "/v1/apps/../crash") == 404
    assert post(client, make_report(), "/v1/crash") == 404  # no LEGACY_CRASH_APP
    assert count(db) == 0


def test_the_marker_is_the_apps_own(client: TestClient, db: Database, app_row: App) -> None:
    with db.sessions() as session:
        app = session.get(App, app_row.id)
        app.frame_marker = "OtherApp"
        session.commit()
    path = f"/v1/apps/{app_row.key}/crash"
    assert post(client, make_report(), path) == 422
    assert post(client, make_report(stack=["libotherapp.so(+0x10)"]), path) == 204


def test_limits_one_sender_per_app(client: TestClient, app_row: App) -> None:
    path = f"/v1/apps/{app_row.key}/crash"
    statuses = [post(client, make_report(), path) for _ in range(ingest.CRASHES_PER_HOUR + 1)]
    assert statuses == [204] * ingest.CRASHES_PER_HOUR + [429]


def test_keeps_the_first_reports_of_a_problem_and_counts_all(db: Database, app_row: App) -> None:
    for _ in range(crashes.MAX_PER_PROBLEM + 5):
        report = crashes.check_report(json.dumps(make_report()).encode(), "SYNTRA")
        with db.sessions() as session:
            assert crashes.store(session, app_row, report) is not None
    assert count(db) == crashes.MAX_PER_PROBLEM
    with db.sessions() as session:
        assert session.scalar(select(Problem.count)) == crashes.MAX_PER_PROBLEM + 5


def test_groups_by_version_reason_and_stack(db: Database, app_row: App) -> None:
    def store(**changes: object) -> None:
        report = crashes.check_report(json.dumps(make_report(**changes)).encode(), "SYNTRA")
        with db.sessions() as session:
            crashes.store(session, app_row, report)

    store()
    store(stack=["SYNTRA(+0x1234)", "libc.so.6(abort+0xaa)"])  # other address in libc: same problem
    store(stack=["SYNTRA(+0x9999)", "libc.so.6(abort+0xdf)"])  # other place in the app: new problem
    store(version="0.3.0")
    store(reason="SIGABRT")
    assert count(db, Problem) == 4


def test_too_many_problems_means_try_later(db: Database, app_row: App, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crashes, "MAX_PROBLEMS_PER_APP", 2)
    results = []
    for frame in ("SYNTRA(+0x1)", "SYNTRA(+0x2)", "SYNTRA(+0x3)", "SYNTRA(+0x1)"):
        report = crashes.check_report(json.dumps(make_report(stack=[frame])).encode(), "SYNTRA")
        with db.sessions() as session:
            results.append(crashes.store(session, app_row, report) is not None)
    assert results == [True, True, False, True]


def test_old_builds_reach_the_legacy_app(settings: Settings, db: Database, app_row: App) -> None:
    legacy = Settings(**(settings.__dict__ | {"legacy_crash_app": "syntra"}))
    with TestClient(create_app(legacy)) as client:
        assert post(client, make_report(), "/v1/crash") == 204
    assert count(db) == 1


def test_sender_address_behind_a_proxy(settings: Settings, db: Database, app_row: App) -> None:
    proxied = Settings(**(settings.__dict__ | {"behind_proxy": True}))
    path = f"/v1/apps/{app_row.key}/crash"
    with TestClient(create_app(proxied)) as client:
        for _ in range(ingest.CRASHES_PER_HOUR):
            assert post(client, make_report(), path, **{"X-Forwarded-For": "1.1.1.1, 10.0.0.1"}) == 204
        assert post(client, make_report(), path, **{"X-Forwarded-For": "1.1.1.1, 10.0.0.1"}) == 429
        assert post(client, make_report(), path, **{"X-Forwarded-For": "1.1.1.1, 10.0.0.2"}) == 204

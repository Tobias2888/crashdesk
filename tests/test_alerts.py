import hashlib
import hmac
import json
import socket
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from crashdesk import alerts, crashes, manage
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.models import AlertRule, AlertTarget, App, CrashReport, Membership, Problem, User
from crashdesk.security.mail import MemoryMailer
from tests.conftest import Clock
from tests.helpers import Browser
from tests.test_accounts import link_in, secured_user
from tests.test_crashes import make_report

NAMED = ["libc.so.6(abort+0xdf)", "Demo(_ZN5Mixer7processEv+0x40)", "Demo(main+0x12)"]


@pytest.fixture
def owner(browser: Browser, make_user, clock: Clock, db: Database, monkeypatch: pytest.MonkeyPatch) -> App:
    secured_user(browser, make_user, clock)
    browser.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    browser.client.app.state.alerts.sleep = lambda seconds: None
    # Webhook hosts in tests are "public" without asking a DNS server
    monkeypatch.setattr(alerts.socket, "getaddrinfo",
                        lambda host, *args, **kwargs: [(socket.AF_INET, 0, 0, "", ("93.184.215.14", 443))])  # fmt: skip
    with db.sessions() as session:
        return session.scalar(select(App))


def crash(client: TestClient, key: str, **changes) -> int:
    body = json.dumps(make_report(**({"stack": ["Demo(+0x1)"]} | changes)))
    return client.post(f"/v1/apps/{key}/crash", content=body, headers={"Content-Type": "application/json"}).status_code


def logs(client: TestClient, key: str, *entries: dict) -> int:
    body = json.dumps({"entries": list(entries)})
    return client.post(f"/v1/apps/{key}/logs", content=body, headers={"Content-Type": "application/json"}).status_code


def add_rule(browser: Browser, **form) -> None:
    assert browser.post("/apps/demo/alerts/rules", form).status_code == 303, form


def email_me(browser: Browser, db: Database) -> None:
    with db.sessions() as session:
        user_id = session.scalar(select(User.id))
    assert browser.post("/apps/demo/alerts/targets", {"kind": "email", "user_id": str(user_id)}).status_code == 303


def report(**changes) -> crashes.Report:
    return crashes.check_report(json.dumps(make_report(**changes)).encode(), "Demo")


def test_signatures_need_function_names() -> None:
    first = crashes.signature(report(version="1.0.0", stack=NAMED), "Demo")
    later = crashes.signature(
        report(version="1.1.0", stack=[NAMED[0], "Demo(_ZN5Mixer7processEv+0x99)", NAMED[2]]), "Demo"
    )
    assert first and first == later  # other addresses, same functions
    assert crashes.signature(report(stack=["Demo(+0x1a2b)", "libc(+0x1)"]), "Demo") == ""
    assert crashes.signature(report(stack=["Demo(_ZN5Other3runEv+0x1)"]), "Demo") != first


def test_a_new_problem_is_told_once(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    add_rule(browser, kind="new_problem")
    email_me(browser, db)
    before = len(mailer.outbox)
    assert crash(browser.client, owner.key) == 204
    assert crash(browser.client, owner.key) == 204
    sent = mailer.outbox[before:]
    assert len(sent) == 1 and sent[0].subject == "[Demo] New crash in 0.2.0: SIGSEGV at Demo(+0x1)"
    assert "http://testserver/apps/demo/problems/" in sent[0].text and sent[0].to == "person@example.org"


def test_a_crash_back_in_a_newer_version(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    add_rule(browser, kind="regression")
    email_me(browser, db)
    before = len(mailer.outbox)
    crash(browser.client, owner.key, version="1.0.0", stack=NAMED)
    crash(browser.client, owner.key, version="0.9.0", stack=NAMED)  # older: not "back"
    assert len(mailer.outbox) == before
    crash(browser.client, owner.key, version="1.1.0", stack=[NAMED[0], "Demo(_ZN5Mixer7processEv+0x77)", NAMED[2]])
    assert "back in 1.1.0" in mailer.outbox[-1].subject
    # Addresses only: cannot be told apart from a new problem, so no "back"
    crash(browser.client, owner.key, version="1.0.0", stack=["Demo(+0x5)"])
    crash(browser.client, owner.key, version="1.2.0", stack=["Demo(+0x5)"])
    assert len(mailer.outbox) == before + 1


def test_crash_and_error_rates(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    add_rule(browser, kind="crash_rate", threshold="2")
    add_rule(browser, kind="error_rate", threshold="3")
    email_me(browser, db)
    before = len(mailer.outbox)
    for _ in range(4):
        crash(browser.client, owner.key)
    rates = [mail.subject for mail in mailer.outbox[before:]]
    assert rates == ["[Demo] 3 crashes in this hour"]  # once an hour, not again at 4
    logs(browser.client, owner.key, *[{"message": "x", "level": "error"}] * 3, {"message": "y", "level": "info"})
    assert len(mailer.outbox) == before + 1
    logs(browser.client, owner.key, {"message": "z", "level": "critical"})
    assert mailer.outbox[-1].subject == "[Demo] 4 error lines in this hour"


def test_log_lines_with_a_text(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    add_rule(browser, kind="log_match", query="Out of Memory")
    email_me(browser, db)
    before = len(mailer.outbox)
    logs(browser.client, owner.key, {"message": "all fine"}, {"message": "renderer: out of memory at 2 GB"})
    logs(browser.client, owner.key, {"message": "out of memory again"})  # within the hour: not again
    assert [mail.subject for mail in mailer.outbox[before:]] == ['[Demo] Log line with "Out of Memory"']
    assert "renderer: out of memory at 2 GB" in mailer.outbox[-1].text


@pytest.mark.parametrize("format_", ["json", "discord", "slack"])
def test_webhooks_are_signed(browser: Browser, owner: App, db: Database, format_: str) -> None:
    calls = []
    browser.client.app.state.alerts.client_factory = lambda: httpx.Client(
        transport=httpx.MockTransport(lambda request: calls.append(request) or httpx.Response(204))
    )
    add_rule(browser, kind="new_problem")
    assert browser.post("/apps/demo/alerts/targets", {"kind": "webhook", "url": "https://hooks.example.org/x",
                                                       "format": format_}).status_code == 303  # fmt: skip
    crash(browser.client, owner.key)
    assert len(calls) == 1
    request = calls[0]
    with db.sessions() as session:
        target = session.scalar(select(AlertTarget))
        secret = browser.client.app.state.keys.decrypt(target.secret)
        assert target.last_sent_at is not None and target.last_error == ""
    expected = hmac.new(secret.encode(), request.content, hashlib.sha256).hexdigest()
    assert request.headers["x-crashdesk-signature"] == f"sha256={expected}"
    body = json.loads(request.content)
    key = {"json": "title", "discord": "content", "slack": "text"}[format_]
    assert "New crash in 0.2.0" in body[key]
    assert secret in browser.get("/apps/demo/settings").text  # owners see it to check signatures


def test_failing_webhooks_are_tried_again_and_shown(browser: Browser, owner: App, db: Database) -> None:
    calls = []
    browser.client.app.state.alerts.client_factory = lambda: httpx.Client(
        transport=httpx.MockTransport(lambda request: calls.append(1) or httpx.Response(503))
    )
    browser.post(
        "/apps/demo/alerts/targets", {"kind": "webhook", "url": "https://hooks.example.org/x", "format": "json"}
    )
    add_rule(browser, kind="new_problem")
    crash(browser.client, owner.key)
    assert len(calls) == 3
    assert (
        "Failed" in browser.get("/apps/demo/settings").text and "Answer 503" in browser.get("/apps/demo/settings").text
    )
    page = browser.post("/apps/demo/alerts/targets/1/test").text
    assert "The test alert failed: Answer 503" in page and len(calls) == 4  # the test tries once
    assert page.count("Failed") == 1


@pytest.mark.parametrize(
    ("url", "address"),
    [
        ("http://hooks.example.org/x", "93.184.215.14"),
        ("https://user:pw@hooks.example.org/x", "93.184.215.14"),
        ("https://hooks.example.org/x", "127.0.0.1"),
        ("https://hooks.example.org/x", "10.1.2.3"),
        ("https://hooks.example.org/x", "169.254.169.254"),
        ("https://hooks.example.org/x", "::1"),
    ],
)
def test_webhooks_only_reach_public_addresses(monkeypatch: pytest.MonkeyPatch, url: str, address: str) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(alerts.socket, "getaddrinfo", lambda *args, **kwargs: [(family, 0, 0, "", (address, 443))])
    with pytest.raises(alerts.WebhookError):
        alerts.check_webhook_url(url, allow_private=False)
    if url.startswith(("http://hooks", "https://hooks")):
        alerts.check_webhook_url(url, allow_private=True)  # allowed on purpose (own network)


def test_only_owners_change_alerts(
    client: TestClient, browser: Browser, owner: App, make_user, clock: Clock, db: Database, mailer: MemoryMailer
) -> None:
    member = Browser(TestClient(client.app))
    secured_user(member, make_user, clock, "member@example.org")
    browser.post("/apps/demo/invites", {"email": "member@example.org", "role": "member"})
    member.post(link_in(mailer, "invite"))
    assert member.post("/apps/demo/alerts/rules", {"kind": "new_problem"}).status_code == 403
    assert "Alerts" not in member.get("/apps/demo/settings").text
    # Email targets only for members of the app
    assert browser.post("/apps/demo/alerts/targets", {"kind": "email", "user_id": "9999"}).status_code == 400
    assert browser.post("/apps/demo/alerts/rules", {"kind": "crash_rate"}).status_code == 400  # no threshold
    add_rule(browser, kind="new_problem")
    assert browser.post("/apps/demo/alerts/rules", {"kind": "new_problem"}).status_code == 400  # twice


def test_test_alert_by_email(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    email_me(browser, db)
    with db.sessions() as session:
        target_id = session.scalar(select(AlertTarget.id))
    assert browser.post(f"/apps/demo/alerts/targets/{target_id}/test").headers["location"].endswith("alert-sent#alerts")
    assert mailer.outbox[-1].subject == "[Demo] Test alert"


def test_alerts_only_go_to_members(browser: Browser, owner: App, db: Database, mailer: MemoryMailer) -> None:
    add_rule(browser, kind="new_problem")
    email_me(browser, db)
    with db.sessions() as session:
        other = User(email="gone@example.org", password_hash="x")
        session.add(other)
        session.flush()
        session.add(Membership(app_id=owner.id, user_id=other.id, role="member"))
        session.add(AlertTarget(app_id=owner.id, kind="email", user_id=other.id))
        session.commit()
        session.delete(session.get(Membership, (owner.id, other.id)))
        session.commit()
    before = len(mailer.outbox)
    crash(browser.client, owner.key)
    assert [mail.to for mail in mailer.outbox[before:]] == ["person@example.org"]


# ---- import of the old server's folders ----------------------------------------------------------------------------


def test_import_of_the_old_reports(tmp_path, owner: App, db: Database, settings: Settings, monkeypatch) -> None:
    folder = tmp_path / "reports"
    for index in range(3):
        problem = folder / "0.2.0-abcdef0123456789"
        problem.mkdir(parents=True, exist_ok=True)
        old = make_report(stack=["Demo(+0x10)"]) | {"received": 1_760_000_000 + index}
        (problem / f"{old['id']}.json").write_text(json.dumps(old, indent=1))
    broken = folder / "0.3.0-0000000000000000"
    broken.mkdir()
    (broken / f"{uuid.uuid4()}.json").write_text('{"format": 1}')
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    assert manage.main(["import-reports", str(folder), "--app", "demo"]) == 1  # one was skipped
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(CrashReport)) == 3
        problem = session.scalar(select(Problem))
        assert problem.count == 3 and problem.first_seen.timestamp() == 1_760_000_000
        assert problem.last_seen.timestamp() == 1_760_000_002
    assert manage.main(["import-reports", str(folder), "--app", "nope"]) == 1
    # Imported twice: nothing doubles
    manage.main(["import-reports", str(folder), "--app", "demo"])
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(CrashReport)) == 3


def test_rules_stay_with_the_app(browser: Browser, owner: App, db: Database) -> None:
    add_rule(browser, kind="new_problem")
    browser.post("/apps/demo/delete", {"confirm": "demo"})
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(AlertRule)) == 0

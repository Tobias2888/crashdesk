"""Everything also works on a server without SMTP."""

import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from crashdesk import manage, server_settings
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.models import AlertTarget, App, AuditEntry, User
from tests.conftest import PASSWORD, Clock
from tests.helpers import Browser
from tests.test_accounts import secured_user

NEW = "another good password"


def shown_link(response, path: str) -> str:
    assert response.status_code == 200, response.text
    return re.search(rf"<pre>http://testserver(/{path}/[\w-]+)</pre>", response.text).group(1)


def user(db: Database, email: str) -> User:
    with db.sessions() as session:
        return session.scalar(select(User).where(User.email == email))


@pytest.fixture
def admin(plain_client: TestClient, make_user, clock: Clock, db: Database) -> Browser:
    browser = Browser(plain_client)
    secured_user(browser, make_user, clock, "admin@example.org")
    with db.sessions() as session:
        session.scalar(select(User)).is_admin = True
        session.commit()
    return browser


@pytest.fixture
def visitor(plain_client: TestClient) -> Browser:
    return Browser(TestClient(plain_client.app))


def test_an_account_invitation_is_shown(admin: Browser, visitor: Browser, db: Database) -> None:
    assert "Make invitation link" in admin.get("/admin").text
    link = shown_link(admin.post("/admin/invite", {"email": "new@example.org"}), "invite")
    token = link.rsplit("/", 1)[1]
    assert visitor.get(link).headers["location"] == f"/register?invite={token}"
    form = {"email": "x", "password": PASSWORD, "password_again": PASSWORD, "invite": token}
    assert visitor.post("/register", form).headers["location"] == "/account/setup"
    assert user(db, "new@example.org").email_verified_at is None  # the admin has seen the link too


def test_an_app_invitation_is_shown(admin: Browser, visitor: Browser, make_user, clock: Clock) -> None:
    secured_user(visitor, make_user, clock, "friend@example.org")
    admin.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    link = shown_link(admin.post("/apps/demo/invites", {"email": "friend@example.org", "role": "member"}), "invite")
    assert visitor.post(link).headers["location"] == "/apps/demo"
    assert visitor.get("/apps/demo").status_code == 200


def test_an_admin_passes_on_a_password_link(admin: Browser, visitor: Browser, make_user, db: Database) -> None:
    make_user("user@example.org")
    assert "sends no e-mail" in visitor.get("/forgot").text
    assert "sends no e-mail" in visitor.post("/forgot", {"email": "user@example.org"}).text
    target = user(db, "user@example.org").id
    link = shown_link(admin.post(f"/admin/users/{target}/reset-password"), "reset")
    form = {"password": NEW, "password_again": NEW}
    assert visitor.post(link, form).headers["location"] == "/login?done=reset"
    assert visitor.post(link, form).status_code == 400  # once
    assert visitor.login("user@example.org", NEW).headers["location"].startswith("/account/setup")
    with db.sessions() as session:
        entry = session.scalar(select(AuditEntry).where(AuditEntry.action == "password reset link shown to admin"))
        assert entry.user_id == target


def test_the_command_line_makes_a_password_link(visitor: Browser, make_user, monkeypatch, capsys, settings) -> None:
    make_user("admin@example.org", admin=True)
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    assert manage.main(["reset-password", "nobody@example.org"]) == 1
    assert manage.main(["reset-password", "Admin@example.org"]) == 0
    link = re.search(r"http://testserver(/reset/[\w-]+)", capsys.readouterr().out).group(1)
    assert visitor.post(link, {"password": NEW, "password_again": NEW}).headers["location"] == "/login?done=reset"


def test_nobody_waits_for_a_confirmation_mail(visitor: Browser, db: Database, make_user) -> None:
    make_user("waiting@example.org", verified=False)  # registered while the server still had SMTP
    with db.sessions() as session:
        server_settings.put(session, "registration", "open")
        server_settings.put(session, "email_confirmation", "on")
        session.scalar(select(User)).must_confirm_email = True
        session.commit()
    assert visitor.login("waiting@example.org", PASSWORD).headers["location"].startswith("/account/setup")
    visitor.post("/logout")
    form = {"email": "new@example.org", "password": PASSWORD, "password_again": PASSWORD}
    assert visitor.post("/register", form).headers["location"] == "/account/setup"


def test_security_changes_are_on_the_account_page(admin: Browser) -> None:
    page = admin.get("/account").text
    assert "Recent activity" in page and "authenticator app added" in page


def test_alerts_point_to_webhooks(admin: Browser, db: Database) -> None:
    admin.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    page = admin.get("/apps/demo/settings").text
    assert "Add webhook" in page and "Add e-mail" not in page
    person = user(db, "admin@example.org").id
    response = admin.post("/apps/demo/alerts/targets", {"kind": "email", "user_id": str(person)})
    assert response.status_code == 400 and "add a webhook instead" in response.text
    with db.sessions() as session:  # added while the server still had SMTP
        session.add(AlertTarget(app_id=session.scalar(select(App.id)), kind="email", user_id=person))
        session.commit()
    assert "no e-mail set up" in admin.get("/apps/demo/settings").text

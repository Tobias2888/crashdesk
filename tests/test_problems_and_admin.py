import io
import json
import re
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from crashdesk.db import Database
from crashdesk.models import App, AuditEntry, User, WebSession
from crashdesk.security.mail import MemoryMailer
from tests.conftest import PASSWORD, Clock
from tests.helpers import Browser
from tests.test_accounts import link_in, secured_user
from tests.test_apps_and_tokens import new_token
from tests.test_crashes import make_report


def send(client: TestClient, key: str, **changes) -> int:
    body = json.dumps(make_report(**changes))
    return client.post(f"/v1/apps/{key}/crash", content=body, headers={"Content-Type": "application/json"}).status_code


def app_with_crashes(browser: Browser, db: Database) -> App:
    browser.post("/apps", {"name": "SYNTRA", "slug": "syntra", "marker": "SYNTRA"})
    with db.sessions() as session:
        app = session.scalar(select(App))
    for _ in range(3):
        assert send(browser.client, app.key) == 204
    assert (
        send(browser.client, app.key, version="0.10.0", reason="SIGABRT", stack=["libc(+0x1)", "SYNTRA(+0x77)"]) == 204
    )
    assert send(browser.client, app.key, version="0.9.0", stack=["SYNTRA<b>bold</b>(+0x1)"], message="<i>x</i>") == 204
    return app


def unconfirm(db: Database) -> None:
    with db.sessions() as session:
        for row in session.scalars(select(WebSession)):
            row.confirmed_at = None
        session.commit()


# ---- crash pages ---------------------------------------------------------------------------------------------------


def test_problems_are_listed_most_frequent_first(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    app_with_crashes(browser, db)
    page = browser.get("/apps/syntra").text
    rows = re.findall(r"<td><strong>(\d+)</strong></td>", page)
    assert rows == ["3", "1", "1"]
    assert "SYNTRA(+0x77)" in page  # the app's own frame, not libc
    # Versions are compared as numbers
    assert page.index("0.10.0 (1)") < page.index("0.9.0 (1)") < page.index("0.2.0 (3)")
    filtered = browser.get("/apps/syntra?version=0.10.0").text
    assert re.findall(r"<td><strong>(\d+)</strong></td>", filtered) == ["1"]
    # What the app sent is shown, never run
    assert "<b>bold</b>" not in page and "&lt;b&gt;bold&lt;/b&gt;" in page
    assert "<i>x</i>" not in page


def test_a_problem_with_its_reports_and_downloads(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    app_with_crashes(browser, db)
    problem_link = re.search(r'href="(/apps/syntra/problems/\d+)"', browser.get("/apps/syntra").text).group(1)
    page = browser.get(problem_link).text
    assert page.count("<details") == 3 and "Linux (3)" in page
    archive = zipfile.ZipFile(io.BytesIO(browser.get(problem_link + "/download").content))
    names = archive.namelist()
    assert "problem.json" in names and len([name for name in names if name.startswith("reports/")]) == 3
    report = json.loads(archive.read([name for name in names if name.startswith("reports/")][0]))
    assert report["stack"] == ["SYNTRA(+0x1234)", "libc.so.6(abort+0xdf)"] and report["format"] == 1
    report_link = re.search(r'href="(/apps/syntra/reports/\d+/download)"', page).group(1)
    response = browser.get(report_link)
    assert response.headers["content-disposition"].startswith("attachment")
    assert json.loads(response.content)["reason"] == "SIGSEGV"


def test_members_read_and_owners_delete(
    client: TestClient, browser: Browser, make_user, clock: Clock, db: Database, mailer: MemoryMailer
) -> None:
    secured_user(browser, make_user, clock)
    app_with_crashes(browser, db)
    problem_link = re.search(r'href="(/apps/syntra/problems/\d+)"', browser.get("/apps/syntra").text).group(1)
    member = Browser(TestClient(client.app))
    secured_user(member, make_user, clock, "member@example.org")
    stranger = Browser(TestClient(client.app))
    secured_user(stranger, make_user, clock, "stranger@example.org")
    browser.post("/apps/syntra/invites", {"email": "member@example.org", "role": "member"})
    member.post(link_in(mailer, "invite"))

    assert member.get(problem_link).status_code == 200
    assert stranger.get(problem_link).status_code == 404
    assert stranger.get(problem_link + "/download").status_code == 404
    assert member.post(problem_link + "/delete").status_code == 403
    assert browser.post(problem_link + "/delete").headers["location"] == "/apps/syntra?done=problem-deleted"
    assert browser.get(problem_link).status_code == 404


def test_api_reads_problems(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    app = app_with_crashes(browser, db)
    browser.post("/apps", {"name": "Other", "slug": "other", "marker": "Other"})
    token = new_token(browser, [app.id])
    headers = {"Authorization": f"Bearer {token}"}
    listed = browser.client.get("/api/v1/apps/syntra/problems", headers=headers).json()
    assert listed["total"] == 3 and listed["problems"][0]["count"] == 3
    problem_id = listed["problems"][0]["id"]
    detail = browser.client.get(f"/api/v1/apps/syntra/problems/{problem_id}", headers=headers).json()
    assert len(detail["reports"]) == 3
    download = browser.client.get(f"/api/v1/apps/syntra/problems/{problem_id}/download", headers=headers)
    assert download.headers["content-type"] == "application/zip"
    assert browser.client.get("/api/v1/apps/other/problems", headers=headers).status_code == 404
    assert browser.client.get("/api/v1/apps/syntra/problems/999999", headers=headers).status_code == 404


# ---- admin panel ---------------------------------------------------------------------------------------------------


def admin_and_user(client: TestClient, browser: Browser, make_user, clock: Clock, db: Database) -> tuple[str, Browser]:
    secret, _ = secured_user(browser, make_user, clock, "admin@example.org")
    with db.sessions() as session:
        session.scalar(select(User)).is_admin = True
        session.commit()
    other = Browser(TestClient(client.app))
    secured_user(other, make_user, clock, "user@example.org")
    return secret, other


def user_id(db: Database, email: str) -> int:
    with db.sessions() as session:
        return session.scalar(select(User.id).where(User.email == email))


def test_only_admins_see_the_panel(client: TestClient, browser: Browser, make_user, clock: Clock, db) -> None:
    _, other = admin_and_user(client, browser, make_user, clock, db)
    assert other.get("/admin").status_code == 404
    assert other.post(f"/admin/users/{user_id(db, 'admin@example.org')}/lock").status_code == 404
    page = browser.get("/admin").text
    assert "user@example.org" in page and "app" in page
    assert 'href="/admin"' in browser.get("/apps").text and 'href="/admin"' not in other.get("/apps").text


def test_lock_and_unlock(client: TestClient, browser: Browser, make_user, clock: Clock, db) -> None:
    _, other = admin_and_user(client, browser, make_user, clock, db)
    target = user_id(db, "user@example.org")
    assert browser.post(f"/admin/users/{target}/lock").headers["location"] == "/admin?done=locked"
    assert other.get("/apps").headers["location"].startswith("/login")
    assert other.post("/login", {"email": "user@example.org", "password": PASSWORD}).status_code == 403
    assert "locked" in browser.get("/admin").text
    browser.post(f"/admin/users/{target}/unlock")
    assert other.post("/login", {"email": "user@example.org", "password": PASSWORD}).status_code == 303
    # Not yourself, and never the last admin
    me = user_id(db, "admin@example.org")
    assert browser.post(f"/admin/users/{me}/lock").headers["location"] == "/admin?done=not-yourself"
    assert (
        browser.post(f"/admin/users/{me}/admin", {"admin": "false"}).headers["location"] == "/admin?done=not-yourself"
    )


def test_admin_changes_need_confirmation_and_are_audited(
    client: TestClient, browser: Browser, make_user, clock: Clock, db
) -> None:
    secret, _ = admin_and_user(client, browser, make_user, clock, db)
    unconfirm(db)
    target = user_id(db, "user@example.org")
    assert browser.post(f"/admin/users/{target}/lock").headers["location"].startswith("/account/confirm")
    browser.confirm(PASSWORD, secret, clock.tick())
    browser.post(f"/admin/users/{target}/lock")
    with db.sessions() as session:
        entry = session.scalar(select(AuditEntry).where(AuditEntry.action == "account locked"))
        assert entry.actor_id == user_id(db, "admin@example.org") and entry.user_id == target
    page = browser.get("/admin/audit?q=user@example").text
    assert "account locked" in page and "admin@example.org" in page


def test_password_link_and_2fa_reset(
    client: TestClient, browser: Browser, make_user, clock: Clock, db, mailer: MemoryMailer
) -> None:
    _, other = admin_and_user(client, browser, make_user, clock, db)
    target = user_id(db, "user@example.org")
    browser.post(f"/admin/users/{target}/reset-password")
    assert mailer.outbox[-1].to == "user@example.org" and "admin sent you" in mailer.outbox[-1].text
    link = link_in(mailer, "reset")
    assert "Set a new password" in Browser(TestClient(client.app)).get(link).text

    browser.post(f"/admin/users/{target}/reset-2fa")
    assert "was reset" in mailer.outbox[-1].subject
    assert other.get("/apps").headers["location"].startswith("/login")
    assert (
        other.post("/login", {"email": "user@example.org", "password": PASSWORD})
        .headers["location"]
        .startswith("/account/setup")
    )


def test_registration_modes_and_invitations(
    client: TestClient, browser: Browser, make_user, clock: Clock, db, mailer: MemoryMailer
) -> None:
    admin_and_user(client, browser, make_user, clock, db)
    visitor = Browser(TestClient(client.app))
    assert "only accepts people who were invited" in visitor.get("/register").text
    browser.post("/admin/registration", {"mode": "paused", "message": "Back on Monday"})
    assert "Back on Monday" in visitor.get("/register").text
    browser.post("/admin/registration", {"mode": "open", "message": ""})
    assert 'name="password_again"' in visitor.get("/register").text
    assert 'name="email_confirmation" value="true" >' in browser.get("/admin").text  # off
    browser.post("/admin/registration", {"mode": "open", "message": "", "email_confirmation": "true"})
    assert 'name="email_confirmation" value="true" checked' in browser.get("/admin").text
    assert browser.post("/admin/registration", {"mode": "wide open"}).status_code == 400

    browser.post("/admin/registration", {"mode": "closed", "message": ""})
    assert browser.post("/admin/invite", {"email": "new@example.org"}).headers["location"] == "/admin?done=invited"
    token = link_in(mailer, "invite").rsplit("/", 1)[1]
    form = {"email": "x", "password": PASSWORD, "password_again": PASSWORD, "invite": token}
    assert visitor.post("/register", form).headers["location"] == "/account/setup"
    assert browser.post("/admin/invite", {"email": "user@example.org"}).headers["location"] == "/admin?done=exists"


def test_admin_search(client: TestClient, browser: Browser, make_user, clock: Clock, db) -> None:
    admin_and_user(client, browser, make_user, clock, db)
    page = browser.get("/admin?q=USER@").text
    assert "user@example.org" in page and "admin@example.org</td>" not in page
    assert "Users (0)" in browser.get("/admin?q=%25").text  # % is searched as text


def test_admins_send_a_test_mail(client: TestClient, browser: Browser, make_user, clock: Clock, db, mailer) -> None:
    _, other = admin_and_user(client, browser, make_user, clock, db)
    page = browser.post("/admin/test-mail", {"to": "me@example.org"}).text
    assert "Test mail sent to me@example.org" in page
    assert mailer.outbox[-1].to == "me@example.org" and mailer.outbox[-1].subject == "Crashdesk test mail"
    assert "could not be sent" in browser.post("/admin/test-mail", {"to": "not an address"}).text
    assert other.post("/admin/test-mail", {"to": "me@example.org"}).status_code == 404


def test_a_failing_smtp_server_is_explained(settings) -> None:
    from crashdesk.config import Settings
    from crashdesk.security.mail import Mail, Mailer

    unset = Mailer(settings)
    assert "not set up" in unset.deliver(Mail("a@example.org", "s", "t"))
    nowhere = Settings(**(settings.__dict__ | {"smtp_host": "127.0.0.1", "smtp_port": 1, "smtp_from": "c@example.org"}))
    error = Mailer(nowhere).deliver(Mail("a@example.org", "s", "t"))
    assert error is not None and "refused" in error.lower()


# ---- deleting accounts -----------------------------------------------------------------------------------------------


def test_deleting_an_account(
    client: TestClient, browser: Browser, make_user, clock: Clock, db, mailer: MemoryMailer
) -> None:
    from crashdesk.models import ApiToken, Membership, Passkey, RecoveryCode

    secret, other = admin_and_user(client, browser, make_user, clock, db)
    # The user owns one app alone and is a member of the admin's app
    other.post("/apps", {"name": "Solo", "slug": "solo", "marker": "Solo"})
    browser.post("/apps", {"name": "Shared", "slug": "shared", "marker": "Shared"})
    browser.post("/apps/shared/invites", {"email": "user@example.org", "role": "member"})
    other.post(link_in(mailer, "invite"))
    with db.sessions() as session:
        solo_key = session.scalar(select(App.key).where(App.slug == "solo"))
        solo_id = session.scalar(select(App.id).where(App.slug == "solo"))
    new_token(other, [solo_id])
    target = user_id(db, "user@example.org")

    page = browser.get(f"/admin/users/{target}/delete").text
    assert "only owner of <strong>Solo</strong>" in page and "Shared (member)" in page
    # Typed address and the apps they own alone are both needed
    assert browser.post(f"/admin/users/{target}/delete", {"confirm": "someone@else"}).status_code == 400
    refused = browser.post(f"/admin/users/{target}/delete", {"confirm": "user@example.org"})
    assert refused.status_code == 400 and "give them another owner" in refused.text
    done = browser.post(f"/admin/users/{target}/delete", {"confirm": "USER@example.org", "with_apps": "true"})
    assert done.headers["location"] == "/admin?done=user-deleted"

    with db.sessions() as session:
        assert session.get(User, target) is None
        assert session.scalar(select(App).where(App.slug == "solo")) is None
        assert session.scalar(select(App).where(App.slug == "shared")) is not None
        for table in (Membership, Passkey, RecoveryCode, ApiToken, WebSession):
            assert session.scalar(select(func.count()).select_from(table).where(table.user_id == target)) == 0
        entry = session.scalar(select(AuditEntry).where(AuditEntry.action == "account deleted"))
        assert entry.details == "user@example.org"
    assert other.get("/apps").headers["location"].startswith("/login")
    assert other.post("/login", {"email": "user@example.org", "password": PASSWORD}).status_code == 400
    # The app key of the deleted app no longer takes crashes
    assert send(client, solo_key) == 404
    assert "user@example.org" not in browser.get("/admin").text


def test_apps_with_another_owner_stay(
    client: TestClient, browser: Browser, make_user, clock: Clock, db, mailer
) -> None:
    _, other = admin_and_user(client, browser, make_user, clock, db)
    other.post("/apps", {"name": "Team", "slug": "team", "marker": "Team"})
    other.post("/apps/team/invites", {"email": "admin@example.org", "role": "owner"})
    browser.post(link_in(mailer, "invite"))
    target = user_id(db, "user@example.org")
    assert "only owner" not in browser.get(f"/admin/users/{target}/delete").text
    assert browser.post(f"/admin/users/{target}/delete", {"confirm": "user@example.org"}).status_code == 303
    assert browser.get("/apps/team/settings").status_code == 200


def test_deleting_is_guarded(client: TestClient, browser: Browser, make_user, clock: Clock, db) -> None:
    secret, other = admin_and_user(client, browser, make_user, clock, db)
    me = user_id(db, "admin@example.org")
    assert browser.get(f"/admin/users/{me}/delete").headers["location"] == "/admin?done=not-yourself"
    assert browser.post(f"/admin/users/{me}/delete", {"confirm": "admin@example.org"}).headers["location"] == (
        "/admin?done=not-yourself"
    )
    target = user_id(db, "user@example.org")
    assert other.get(f"/admin/users/{me}/delete").status_code == 404  # not an admin
    unconfirm(db)
    response = browser.post(f"/admin/users/{target}/delete", {"confirm": "user@example.org"})
    assert response.headers["location"].startswith("/account/confirm")
    with db.sessions() as session:
        assert session.get(User, target) is not None

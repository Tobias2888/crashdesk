import re
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from crashdesk import manage
from crashdesk.config import Settings
from crashdesk.db import Database, utcnow
from crashdesk.models import ApiToken, App, Membership, Passkey, User, WebSession
from crashdesk.security.mail import MemoryMailer
from tests.conftest import PASSWORD, Clock
from tests.helpers import Browser
from tests.test_accounts import link_in, secured_user


def create_app(browser: Browser, slug: str = "syntra", marker: str = "SYNTRA"):
    return browser.post("/apps", {"name": slug.title(), "slug": slug, "marker": marker})


def test_create_an_app_and_see_its_address(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    assert create_app(browser).headers["location"] == "/apps/syntra/settings"
    page = browser.get("/apps/syntra/settings").text
    with db.sessions() as session:
        app = session.scalar(select(App))
    assert f"http://testserver/v1/apps/{app.key}/crash" in page
    assert create_app(browser).status_code == 400  # taken
    assert browser.post("/apps", {"name": "X", "slug": "Bad Slug", "marker": "X1"}).status_code == 400
    assert browser.post("/apps", {"name": "X", "slug": "ok-slug", "marker": "<script>"}).status_code == 400


def test_others_cannot_see_an_app(client: TestClient, browser: Browser, make_user, clock: Clock) -> None:
    secured_user(browser, make_user, clock)
    create_app(browser)
    stranger = Browser(TestClient(client.app))
    secured_user(stranger, make_user, clock, "stranger@example.org")
    assert stranger.get("/apps/syntra/settings").status_code == 404
    assert stranger.post("/apps/syntra/key").status_code == 404
    assert "Syntra" not in stranger.get("/apps").text


def test_invite_someone_while_registration_is_closed(
    client: TestClient, browser: Browser, make_user, clock: Clock, mailer: MemoryMailer, db: Database
) -> None:
    secured_user(browser, make_user, clock)
    create_app(browser)
    assert browser.post("/apps/syntra/invites", {"email": "Friend@Example.org", "role": "member"}).status_code == 303
    link = link_in(mailer, "invite")

    friend = Browser(TestClient(client.app))
    response = friend.get(link)
    assert response.headers["location"].startswith("/register?invite=")
    page = friend.get(response.headers["location"]).text
    assert "friend@example.org" in page and "readonly" in page
    token = link.rsplit("/", 1)[1]
    form = {"email": "other@example.org", "password": PASSWORD, "password_again": PASSWORD, "invite": token}
    assert friend.post("/register", form).headers["location"] == "/account/setup"
    friend.add_totp(clock.tick())
    assert "Syntra" in friend.get("/apps").text
    with db.sessions() as session:
        user = session.scalar(select(User).where(User.email == "friend@example.org"))
        assert user is not None and user.email_verified_at is not None  # the invited address, not the typed one
        assert session.get(Membership, (session.scalar(select(App.id)), user.id)).role == "member"
    # An invitation works once
    assert Browser(TestClient(client.app)).get(link).status_code == 400


def test_an_existing_user_accepts_after_logging_in(
    client: TestClient, browser: Browser, make_user, clock: Clock, mailer: MemoryMailer
) -> None:
    secured_user(browser, make_user, clock)
    create_app(browser)
    friend = Browser(TestClient(client.app))
    secret, _ = secured_user(friend, make_user, clock, "friend@example.org")
    friend.post("/logout")
    browser.post("/apps/syntra/invites", {"email": "friend@example.org", "role": "owner"})
    link = link_in(mailer, "invite")
    assert friend.get(link).headers["location"] == f"/login?next={link}"
    friend.login("friend@example.org", PASSWORD, secret, clock.tick())
    assert "Join" in friend.get(link).text
    assert friend.post(link).headers["location"] == "/apps/syntra"
    assert friend.get("/apps/syntra/settings").status_code == 200


def test_an_app_keeps_an_owner(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    create_app(browser)
    with db.sessions() as session:
        me = session.scalar(select(User))
    assert "at least one owner" in browser.post(f"/apps/syntra/members/{me.id}/remove").text
    assert "at least one owner" in browser.post(f"/apps/syntra/members/{me.id}/role", {"role": "member"}).text


def test_new_key_and_delete_need_confirmation(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    create_app(browser)
    with db.sessions() as session:
        old_key = session.scalar(select(App.key))
        for row in session.scalars(select(WebSession)):
            row.confirmed_at = None
        session.commit()
    assert browser.post("/apps/syntra/key").headers["location"].startswith("/account/confirm")
    browser.confirm(PASSWORD, secret, clock.tick())
    assert browser.post("/apps/syntra/key").status_code == 303
    with db.sessions() as session:
        assert session.scalar(select(App.key)) != old_key
    assert browser.post("/apps/syntra/delete", {"confirm": "wrong"}).status_code == 400
    assert browser.post("/apps/syntra/delete", {"confirm": "syntra"}).headers["location"] == "/apps?done=deleted"
    with db.sessions() as session:
        assert session.scalar(select(App)) is None


# ---- API tokens ----------------------------------------------------------------------------------------------------


def new_token(browser: Browser, apps: list[int], days: str = "30") -> str:
    page = browser.post("/account/tokens", {"name": "Script", "apps": apps, "days": days}).text
    return re.search(r"<pre>(cd_[\w-]+)</pre>", page).group(1)


def test_api_tokens_read_only_their_apps(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secured_user(browser, make_user, clock)
    create_app(browser, "one")
    create_app(browser, "two")
    with db.sessions() as session:
        one, two = session.scalars(select(App.id).order_by(App.slug)).all()
    token = new_token(browser, [one])
    api = browser.client
    assert api.get("/api/v1/apps").status_code == 401
    assert api.get("/api/v1/apps", headers={"Authorization": "Bearer cd_wrong"}).status_code == 401
    listed = api.get("/api/v1/apps", headers={"Authorization": f"Bearer {token}"}).json()
    assert listed == [{"slug": "one", "name": "One"}]
    with db.sessions() as session:
        assert session.scalar(select(ApiToken.token_hash)) != token
        assert token not in browser.get("/account").text  # shown once

    # Not for apps of others
    assert browser.post("/account/tokens", {"name": "x", "apps": [9999], "days": "30"}).status_code == 400
    # Revoked, expired, owner locked or no longer a member: nothing
    with db.sessions() as session:
        row = session.scalar(select(ApiToken))
        row.expires_at = utcnow() - timedelta(seconds=1)
        session.commit()
    assert api.get("/api/v1/apps", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    second = new_token(browser, [one, two], days="")
    with db.sessions() as session:
        session.delete(session.get(Membership, (one, session.scalar(select(User.id)))))
        session.commit()
    listed = api.get("/api/v1/apps", headers={"Authorization": f"Bearer {second}"}).json()
    assert [app["slug"] for app in listed] == ["two"]
    with db.sessions() as session:
        token_id = session.scalar(select(ApiToken.id).where(ApiToken.expires_at.is_(None)))
    browser.post(f"/account/tokens/{token_id}/revoke")
    assert api.get("/api/v1/apps", headers={"Authorization": f"Bearer {second}"}).status_code == 401


# ---- command line --------------------------------------------------------------------------------------------------


def test_reset_2fa_from_the_command_line(
    browser: Browser, make_user, clock: Clock, db: Database, settings: Settings, monkeypatch
) -> None:
    secured_user(browser, make_user, clock)
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    assert manage.main(["reset-2fa", "person@example.org"]) == 0
    with db.sessions() as session:
        user = session.scalar(select(User))
        assert user.totp_enabled_at is None and session.scalar(select(Passkey)) is None
    assert browser.get("/apps").headers["location"].startswith("/login")
    response = browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert response.headers["location"].startswith("/account/setup")

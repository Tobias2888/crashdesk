import re

import pyotp
import pytest
from sqlalchemy import func, select

from crashdesk import server_settings
from crashdesk.db import Database
from crashdesk.models import AuditEntry, RecoveryCode, User, WebSession
from crashdesk.security.mail import MemoryMailer
from tests.conftest import PASSWORD, Clock
from tests.helpers import Browser, SoftPasskey


def link_in(mailer: MemoryMailer, path: str) -> str:
    match = re.search(rf"http://testserver(/{path}/[\w-]+)", mailer.outbox[-1].text)
    assert match, mailer.outbox[-1].text
    return match.group(1)


def set_registration(db: Database, mode: str, confirmation: bool = False) -> None:
    with db.sessions() as session:
        server_settings.put(session, "registration", mode)
        server_settings.put(session, "email_confirmation", "on" if confirmation else "off")
        session.commit()


def secured_user(browser: Browser, make_user, clock: Clock, email: str = "person@example.org"):
    """An account with TOTP set up and a fresh login; returns the TOTP secret and recovery codes."""
    make_user(email)
    assert browser.login(email, PASSWORD).headers["location"].startswith("/account/setup")
    return browser.add_totp(clock.tick())


# ---- registration --------------------------------------------------------------------------------------------------


def test_registration_starts_closed(browser: Browser, db: Database) -> None:
    assert "only accepts people who were invited" in browser.get("/register").text
    response = browser.post("/register", {"email": "a@example.org", "password": PASSWORD, "password_again": PASSWORD})
    assert response.status_code == 403
    set_registration(db, "paused")
    assert "paused" in browser.get("/register").text
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(User)) == 0


def test_open_registration_confirms_the_address_then_requires_2fa(
    browser: Browser, db: Database, mailer: MemoryMailer, clock: Clock
) -> None:
    set_registration(db, "open", confirmation=True)
    form = {"email": "New@Example.org", "password": PASSWORD, "password_again": PASSWORD}
    assert browser.post("/register", form).status_code == 200
    assert "confirm your e-mail address" in mailer.outbox[-1].subject
    # Before the address is confirmed, no login
    assert browser.post("/login", {"email": "new@example.org", "password": PASSWORD}).status_code == 403
    assert browser.get(link_in(mailer, "verify")).headers["location"] == "/login?done=verified"

    response = browser.login("new@example.org", PASSWORD)
    assert response.headers["location"].startswith("/account/setup")
    # Nothing but the setup until a second factor exists
    assert browser.get("/apps").headers["location"] == "/account/setup"
    assert browser.get("/account").headers["location"] == "/account/setup"
    secret, codes = browser.add_totp(clock.tick())
    assert len(codes) == 10 and len(set(codes)) == 10
    # The codes are shown once
    assert browser.get("/account/recovery-codes").headers["location"] == "/account"
    assert browser.get("/apps").status_code == 200


def test_registering_a_known_address_tells_nothing(browser: Browser, db: Database, make_user, mailer) -> None:
    set_registration(db, "open", confirmation=True)
    make_user("taken@example.org")
    form = {"email": "taken@example.org", "password": PASSWORD, "password_again": PASSWORD}
    response = browser.post("/register", form)
    assert response.status_code == 200 and "Check your e-mail" in response.text
    assert "already have an account" in mailer.outbox[-1].text


def test_open_registration_without_confirmation(
    browser: Browser, db: Database, make_user, mailer: MemoryMailer, clock: Clock
) -> None:
    set_registration(db, "open")  # the default: no e-mail needed
    form = {"email": "new@example.org", "password": PASSWORD, "password_again": PASSWORD}
    assert browser.post("/register", form).headers["location"] == "/account/setup"
    assert mailer.outbox == []
    browser.add_totp(clock.tick())
    assert browser.get("/apps").status_code == 200
    # Without a mail, the form says that the address is taken
    make_user("taken@example.org")
    other = Browser(browser.client.__class__(browser.client.app))
    form = {"email": "taken@example.org", "password": PASSWORD, "password_again": PASSWORD}
    assert "There is an account with this e-mail address already" in other.post("/register", form).text


def test_turning_confirmation_on_later_keeps_existing_accounts(browser: Browser, db: Database, mailer) -> None:
    set_registration(db, "open")
    form = {"email": "early@example.org", "password": PASSWORD, "password_again": PASSWORD}
    browser.post("/register", form)
    browser.post("/logout")
    set_registration(db, "open", confirmation=True)
    response = browser.post("/login", {"email": "early@example.org", "password": PASSWORD})
    assert response.headers["location"].startswith("/account/setup")  # still allowed in
    browser.post("/logout")
    form = {"email": "late@example.org", "password": PASSWORD, "password_again": PASSWORD}
    assert "Check your e-mail" in browser.post("/register", form).text
    assert browser.post("/login", {"email": "late@example.org", "password": PASSWORD}).status_code == 403


@pytest.mark.parametrize(
    ("password", "again"),
    [("short", "short"), (PASSWORD, PASSWORD + "x"), ("aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa")],
)
def test_weak_or_different_passwords(browser: Browser, db: Database, password: str, again: str) -> None:
    set_registration(db, "open")
    form = {"email": "a@example.org", "password": password, "password_again": again}
    assert browser.post("/register", form).status_code == 400


# ---- login ---------------------------------------------------------------------------------------------------------


def test_login_needs_the_second_factor(browser: Browser, make_user, clock: Clock, db: Database) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    browser.post("/logout")
    assert browser.get("/apps").headers["location"].startswith("/login")

    assert browser.post("/login", {"email": "person@example.org", "password": "wrong password!"}).status_code == 400
    response = browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert response.headers["location"].startswith("/login/second-factor")
    # Password alone opens nothing
    assert browser.get("/apps").headers["location"] == "/login/second-factor"
    assert browser.post("/login/second-factor", {"code": "000000"}).status_code == 400
    code = pyotp.TOTP(secret).at(clock.tick())
    assert browser.post("/login/second-factor", {"code": code}).headers["location"] == "/"
    assert browser.get("/apps").status_code == 200

    # The same code is never accepted twice
    browser.post("/logout")
    browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert browser.post("/login/second-factor", {"code": code}).status_code == 400


def test_recovery_codes_work_once(browser: Browser, make_user, clock: Clock, db: Database, mailer) -> None:
    _, codes = secured_user(browser, make_user, clock)
    browser.post("/logout")
    browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert browser.post("/login/second-factor", {"code": codes[0].upper()}).status_code == 303
    assert "recovery code was used" in mailer.outbox[-1].subject
    browser.post("/logout")
    browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert browser.post("/login/second-factor", {"code": codes[0]}).status_code == 400
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(RecoveryCode).where(RecoveryCode.used_at.is_(None))) == 9


def test_too_many_wrong_codes_end_the_attempt(browser: Browser, make_user, clock: Clock) -> None:
    secured_user(browser, make_user, clock)
    browser.post("/logout")
    browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    statuses = [browser.post("/login/second-factor", {"code": "123456"}).status_code for _ in range(11)]
    assert statuses[-1] == 303 and statuses[:10] == [400] * 10
    assert browser.get("/login/second-factor").headers["location"] == "/login"


def test_login_is_rate_limited(browser: Browser, make_user) -> None:
    make_user()
    statuses = [
        browser.post("/login", {"email": "person@example.org", "password": "wrong password!"}).status_code
        for _ in range(11)
    ]
    assert statuses[-1] == 429


def test_locked_accounts_cannot_log_in_and_lose_their_sessions(browser: Browser, make_user, clock, db) -> None:
    secured_user(browser, make_user, clock)
    assert browser.get("/apps").status_code == 200
    with db.sessions() as session:
        user = session.scalar(select(User))
        user.is_locked = True
        session.commit()
    assert browser.get("/apps").headers["location"].startswith("/login")
    assert browser.post("/login", {"email": "person@example.org", "password": PASSWORD}).status_code == 403


def test_forms_need_the_csrf_token_and_our_origin(browser: Browser, make_user) -> None:
    make_user()
    browser.csrf  # noqa: B018  (gets the cookie)
    response = browser.client.post("/login", data={"email": "person@example.org", "password": PASSWORD})
    assert response.status_code == 403
    response = browser.client.post(
        "/login",
        data={"csrf": browser.csrf, "email": "person@example.org", "password": PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403


def test_next_stays_on_this_server(browser: Browser, make_user, clock) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    browser.post("/logout")
    for target in ("//evil.example/x", "https://evil.example", "/\\evil.example"):
        browser.post("/login", {"email": "person@example.org", "password": PASSWORD, "next": target})
        code = pyotp.TOTP(secret).at(clock.tick())
        response = browser.post("/login/second-factor", {"code": code, "next": target})
        assert response.headers["location"] == "/"
        browser.post("/logout")


# ---- passkeys ------------------------------------------------------------------------------------------------------


def test_a_passkey_as_first_factor_then_login_without_password(browser: Browser, make_user, db, mailer) -> None:
    make_user()
    browser.login("person@example.org", PASSWORD)
    passkey = SoftPasskey()
    response = browser.add_passkey(passkey, "My laptop")
    assert response.status_code == 200, response.text
    assert response.json()["redirect"] == "/account/recovery-codes"
    assert len(re.findall(r"<span>[a-z2-9]{5}-[a-z2-9]{5}</span>", browser.get("/account/recovery-codes").text)) == 10
    assert '"My laptop" was added' in mailer.outbox[-1].subject
    assert 'value="My laptop"' in browser.get("/account").text

    browser.post("/logout")
    response = browser.passkey_login(passkey, next="/account")
    assert response.status_code == 200, response.text
    assert response.json()["redirect"] == "/account"
    assert browser.get("/account").status_code == 200


def test_passkeys_are_checked(browser: Browser, make_user) -> None:
    make_user()
    browser.login("person@example.org", PASSWORD)
    passkey = SoftPasskey()
    # Made for another site
    options = browser.post_json("/account/passkeys/options").json()
    response = browser.post_json(
        "/account/passkeys", {"name": "x", "credential": passkey.create(options, origin="https://evil.example")}
    )
    assert response.status_code == 400
    # Without a name
    options = browser.post_json("/account/passkeys/options").json()
    assert (
        browser.post_json("/account/passkeys", {"name": " ", "credential": passkey.create(options)}).status_code == 400
    )
    assert browser.add_passkey(passkey).status_code == 200

    browser.post("/logout")
    # An unknown passkey, a reused challenge
    assert browser.passkey_login(SoftPasskey()).status_code == 400
    options = browser.post_json("/login/passkey/options").json()
    answer = passkey.get(options)
    assert browser.post_json("/login/passkey", {"credential": answer}).status_code == 200
    browser.post("/logout")
    assert browser.post_json("/login/passkey", {"credential": answer}).status_code == 400


def test_a_passkey_as_second_step_after_the_password(browser: Browser, make_user, clock) -> None:
    make_user()
    browser.login("person@example.org", PASSWORD)
    passkey = SoftPasskey()
    browser.add_passkey(passkey)
    browser.post("/logout")
    response = browser.post("/login", {"email": "person@example.org", "password": PASSWORD})
    assert response.headers["location"].startswith("/login/second-factor")
    assert "Use a passkey" in browser.get("/login/second-factor").text
    # Another account's passkey does not help
    other = Browser(browser.client)
    assert browser.passkey_login(SoftPasskey()).status_code == 400
    assert other.passkey_login(passkey).status_code == 200
    assert browser.get("/apps").status_code == 200


# ---- changes that need a fresh confirmation --------------------------------------------------------------------------


def test_sensitive_changes_need_a_fresh_confirmation(browser: Browser, make_user, clock: Clock, db, mailer) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    # The login counts as a confirmation for 10 minutes; make it old
    with db.sessions() as session:
        for row in session.scalars(select(WebSession)):
            row.confirmed_at = None
        session.commit()
    response = browser.post("/account/recovery-codes")
    assert response.headers["location"].startswith("/account/confirm")
    assert browser.post_json("/account/passkeys/options").json()["error"] == "confirm"

    wrong = browser.post("/account/confirm", {"password": PASSWORD, "code": "000000"})
    assert wrong.status_code == 400
    browser.confirm(PASSWORD, secret, clock.tick())
    assert browser.post("/account/recovery-codes").headers["location"] == "/account/recovery-codes"
    assert "New recovery codes" in mailer.outbox[-1].subject


def test_the_last_second_factor_cannot_be_removed(browser: Browser, make_user, clock: Clock, db) -> None:
    secured_user(browser, make_user, clock)
    response = browser.post("/account/totp/remove")
    assert "Add a passkey first" in response.text
    passkey = SoftPasskey()
    assert browser.add_passkey(passkey).status_code == 200
    assert browser.post("/account/totp/remove").headers["location"] == "/account?done=totp-removed"
    with db.sessions() as session:
        passkey_id = session.scalar(select(User)).passkeys[0].id
    assert "last second factor" in browser.post(f"/account/passkeys/{passkey_id}/delete").text


def test_passkeys_can_be_renamed(browser: Browser, make_user, clock: Clock, db) -> None:
    secured_user(browser, make_user, clock)
    browser.add_passkey(SoftPasskey(), "Old name")
    with db.sessions() as session:
        passkey_id = session.scalar(select(User)).passkeys[0].id
    browser.post(f"/account/passkeys/{passkey_id}/rename", {"name": "YubiKey 5"})
    assert 'value="YubiKey 5"' in browser.get("/account").text
    assert browser.post(f"/account/passkeys/{passkey_id}/rename", {"name": "x" * 61}).status_code == 400
    assert browser.post(f"/account/passkeys/{passkey_id}/rename", {"name": "x" * 201}).status_code == 422
    assert 'value="YubiKey 5"' in browser.get("/account").text


# ---- password reset and sessions -----------------------------------------------------------------------------------


def test_password_reset_keeps_the_second_step(browser: Browser, make_user, clock: Clock, db, mailer) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    other_device = Browser(browser.client.__class__(browser.client.app))
    other_device.login("person@example.org", PASSWORD, secret, clock.tick())
    browser.post("/logout")

    response = browser.post("/forgot", {"email": "PERSON@example.org"})
    assert "If there is an account" in response.text
    link = link_in(mailer, "reset")
    sent = len(mailer.outbox)
    assert "If there is an account" in browser.post("/forgot", {"email": "nobody@example.org"}).text
    assert len(mailer.outbox) == sent  # nothing for unknown addresses, and the same answer

    new = "another good password"
    assert browser.post(link, {"password": new, "password_again": new}).headers["location"] == "/login?done=reset"
    assert browser.post(link, {"password": new, "password_again": new}).status_code == 400  # used up
    with db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(WebSession)) == 0
    assert other_device.get("/apps").headers["location"].startswith("/login")
    response = browser.post("/login", {"email": "person@example.org", "password": new})
    assert response.headers["location"].startswith("/login/second-factor")


def test_sessions_list_and_end(browser: Browser, make_user, clock: Clock, db) -> None:
    secret, _ = secured_user(browser, make_user, clock)
    other = Browser(browser.client.__class__(browser.client.app))
    other.login("person@example.org", PASSWORD, secret, clock.tick())
    page = browser.get("/account").text
    assert page.count('<span class="tag">this one</span>') == 1
    assert "unknown browser" in page  # the test client sends no known browser
    browser.post("/account/sessions/end-others")
    assert other.get("/apps").headers["location"].startswith("/login")
    assert browser.get("/apps").status_code == 200


def test_security_changes_are_audited(browser: Browser, make_user, clock: Clock, db) -> None:
    secured_user(browser, make_user, clock)
    with db.sessions() as session:
        actions = set(session.scalars(select(AuditEntry.action)))
    assert "authenticator app added" in actions


def test_every_page_renders(browser: Browser, make_user, clock: Clock, db, mailer) -> None:
    for path in ("/login", "/register", "/forgot", "/login/second-factor"):
        assert browser.get(path).status_code in (200, 303), path
    secured_user(browser, make_user, clock)
    browser.post("/apps", {"name": "App", "slug": "app", "marker": "App"})
    for path in ("/account", "/account/confirm?next=/apps", "/account/setup", "/apps", "/apps/app/settings"):
        response = browser.get(path)
        assert response.status_code in (200, 303), path
        assert "Content-Security-Policy" in response.headers
    browser.post("/logout")
    browser.post("/forgot", {"email": "person@example.org"})
    assert "Set a new password" in browser.get(link_in(mailer, "reset")).text
    assert browser.get("/nothing-here").status_code == 404
    assert "Not found" in browser.get("/nothing-here").text


def test_adding_a_factor_to_a_secured_account_needs_confirmation(browser: Browser, make_user, clock, db) -> None:
    make_user()
    browser.login("person@example.org", PASSWORD)
    browser.add_passkey(SoftPasskey())
    with db.sessions() as session:
        for row in session.scalars(select(WebSession)):
            row.confirmed_at = None
        session.commit()
    assert browser.get("/account/totp").headers["location"].startswith("/account/confirm")
    assert browser.post("/account/totp", {"code": "123456"}).headers["location"].startswith("/account/confirm")


@pytest.mark.parametrize(
    ("agent", "name"),
    [
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox on Windows"),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15",
            "Safari on macOS",
        ),
        ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0", "Edge on Linux"),
        ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36", "Chrome on Android"),
        ("", "unknown browser"),
    ],
)
def test_browser_names(agent: str, name: str) -> None:
    from crashdesk.web.core import browser_name

    assert browser_name(agent) == name

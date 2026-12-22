import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from crashdesk.db import Database, utcnow
from crashdesk.models import Invite, User
from tests.conftest import Clock
from tests.helpers import Browser
from tests.test_accounts import secured_user

FRIEND = "friend@example.org"


def owner_of_demo(client: TestClient, make_user, clock: Clock) -> Browser:
    owner = Browser(client)
    secured_user(owner, make_user, clock, "owner@example.org")
    owner.post("/apps", {"name": "Demo", "slug": "demo", "marker": "Demo"})
    return owner


def invite(owner: Browser, role: str = "member"):
    return owner.post("/apps/demo/invites", {"email": FRIEND, "role": role})


def pending(browser: Browser) -> list[str]:
    return re.findall(r'action="(/invitations/\d+)/accept"', browser.get("/apps").text)


def unconfirm_address(db: Database) -> None:
    with db.sessions() as session:
        session.scalar(select(User).where(User.email == FRIEND)).email_verified_at = None
        session.commit()


@pytest.mark.parametrize("server", ["client", "plain_client"])
def test_accept_on_the_apps_page(server: str, request, make_user, clock: Clock, db: Database) -> None:
    client = request.getfixturevalue(server)
    owner = owner_of_demo(client, make_user, clock)
    friend, stranger = Browser(TestClient(client.app)), Browser(TestClient(client.app))
    secured_user(friend, make_user, clock, FRIEND)
    secured_user(stranger, make_user, clock, "stranger@example.org")
    assert "Pending invitations" not in friend.get("/apps").text
    invite(owner)
    invite(owner, "owner")  # the newest counts, and is shown once
    page = friend.get("/apps").text
    assert "Pending invitations" in page and "owner@example.org" in page
    [path] = pending(friend)
    assert pending(stranger) == []
    assert stranger.post(f"{path}/accept").status_code == 404
    assert stranger.post(f"{path}/decline").status_code == 404
    assert friend.post(f"{path}/accept").headers["location"] == "/apps/demo"
    assert '<span class="tag">owner</span>' in friend.get("/apps/demo/settings").text
    assert pending(friend) == []
    # The older invitation is gone: it does not bring them back after leaving
    with db.sessions() as session:
        person = session.scalar(select(User.id).where(User.email == FRIEND))
        assert session.scalar(select(func.count()).select_from(Invite)) == 1
    owner.post(f"/apps/demo/members/{person}/remove")
    assert pending(friend) == []


def test_decline(client: TestClient, make_user, clock: Clock) -> None:
    owner = owner_of_demo(client, make_user, clock)
    friend = Browser(TestClient(client.app))
    secured_user(friend, make_user, clock, FRIEND)
    invite(owner)
    [path] = pending(friend)
    assert friend.post(f"{path}/decline").headers["location"] == "/apps?done=declined"
    assert pending(friend) == []
    assert friend.get("/apps/demo").status_code == 404
    assert "Open invitations" not in owner.get("/apps/demo/settings").text


def test_an_unconfirmed_address_needs_the_mailed_link(client: TestClient, make_user, clock: Clock, db) -> None:
    owner = owner_of_demo(client, make_user, clock)
    friend = Browser(TestClient(client.app))
    secured_user(friend, make_user, clock, FRIEND)
    unconfirm_address(db)
    invite(owner)
    assert pending(friend) == []


def test_without_email_nobody_registers_to_grab_an_invitation(plain_client, make_user, clock: Clock, db) -> None:
    owner = owner_of_demo(plain_client, make_user, clock)
    assert "also waits for them" not in invite(owner).text
    friend = Browser(TestClient(plain_client.app))
    secured_user(friend, make_user, clock, FRIEND)
    unconfirm_address(db)
    with db.sessions() as session:
        session.scalar(select(User).where(User.email == FRIEND)).created_at = utcnow()
        session.commit()
    assert pending(friend) == []
    # Invited again, now that the owner is told about the account
    assert "also waits for them" in invite(owner).text
    assert len(pending(friend)) == 1

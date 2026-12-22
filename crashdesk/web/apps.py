"""Apps: create them, invite people, change roles, rotate the key, delete."""

import re
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from crashdesk.alerts import KINDS as ALERT_KINDS
from crashdesk.db import utcnow
from crashdesk.logs import usage_today
from crashdesk.manage import SLUG, new_app_key
from crashdesk.models import AlertRule, AlertTarget, App, Invite, Membership, User
from crashdesk.security.tokens import new_token, token_hash
from crashdesk.web.auth import pending_invites
from crashdesk.web.core import (
    Db,
    FullSession,
    audit,
    check_csrf,
    find_user,
    mail_ready,
    redirect,
    render,
    require_confirmation,
    send_mail,
    show_link,
)

INVITE_TIME = timedelta(days=7)
MARKER = re.compile(r"[\w.+\-]{2,100}")

router = APIRouter()
Csrf = Depends(check_csrf)


def membership(db: Session, user: User, slug: str, owner: bool = False) -> Membership:
    """The user's membership of an app; 404 if there is none, so that nobody learns which apps exist."""
    member = db.scalar(select(Membership).join(App).where(App.slug == slug, Membership.user_id == user.id))
    if member is None:
        raise HTTPException(404)
    if owner and member.role != "owner":
        raise HTTPException(403, "Only owners of the app can do this")
    return member


def settings_page(request: Request, db: Session, member: Membership, status_code: int = 200, **context):
    app = member.app
    members = db.scalars(select(Membership).where(Membership.app_id == app.id).join(User).order_by(User.email)).all()
    invites = db.scalars(
        select(Invite).where(Invite.app_id == app.id, Invite.accepted_at.is_(None), Invite.expires_at > utcnow())
    ).all()
    return render(
        request,
        "apps/settings.html",
        status_code=status_code,
        app=app,
        member=member,
        members=members,
        invites=invites,
        crash_url=f"{request.app.state.settings.public_url}/v1/apps/{app.key}/crash",
        base_url=f"{request.app.state.settings.public_url}/v1/apps/{app.key}",
        usage=usage_today(db, app),
        rules=db.scalars(select(AlertRule).where(AlertRule.app_id == app.id).order_by(AlertRule.id)).all(),
        targets=[
            (target, request.app.state.keys.decrypt(target.secret) if target.secret else "")
            for target in db.scalars(select(AlertTarget).where(AlertTarget.app_id == app.id).order_by(AlertTarget.id))
        ],
        alert_kinds=ALERT_KINDS,
        mail_ready=mail_ready(request),
        **context,
    )


@router.get("/")
def home(session: FullSession):
    return redirect("/apps")


@router.get("/apps")
def apps(request: Request, db: Db, session: FullSession, done: str = ""):
    rows = db.scalars(
        select(Membership).join(App).where(Membership.user_id == session.user_id).order_by(App.name)
    ).all()
    return render(request, "apps/index.html", memberships=rows, done=done,
                  invites=pending_invites(request, db, session.user))  # fmt: skip


@router.post("/apps", dependencies=[Csrf])
def create(
    request: Request,
    db: Db,
    session: FullSession,
    name: Annotated[str, Form(max_length=200)],
    slug: Annotated[str, Form(max_length=200)],
    marker: Annotated[str, Form(max_length=200)],
):
    name, slug, marker = name.strip(), slug.strip().lower(), marker.strip()
    error = None
    if not 1 <= len(name) <= 100:
        error = "The name needs 1 to 100 characters."
    elif not SLUG.fullmatch(slug):
        error = "The short name may only have a-z, 0-9 and -, 2 to 50 characters."
    elif not MARKER.fullmatch(marker):
        error = "The marker needs 2 to 100 letters, digits or . + - _"
    elif db.scalar(select(App.id).where(App.slug == slug)):
        error = "This short name is taken."
    owned = db.scalar(
        select(func.count())
        .select_from(Membership)
        .where(Membership.user_id == session.user_id, Membership.role == "owner")
    )
    if error is None and owned >= 50:
        error = "You own 50 apps already."
    if error:
        rows = db.scalars(select(Membership).join(App).where(Membership.user_id == session.user_id)).all()
        return render(request, "apps/index.html", status_code=400, memberships=rows, error=error,
                      form={"name": name, "slug": slug, "marker": marker})  # fmt: skip
    app = App(name=name, slug=slug, key=new_app_key(), frame_marker=marker)
    app.memberships.append(Membership(user_id=session.user_id, role="owner"))
    db.add(app)
    audit(db, "app created", session.user, details=slug)
    db.commit()
    return redirect(f"/apps/{slug}/settings")


@router.get("/apps/{slug}/settings")
def app_settings(request: Request, db: Db, session: FullSession, slug: str, done: str = ""):
    return settings_page(request, db, membership(db, session.user, slug), done=done)


@router.post("/apps/{slug}/settings", dependencies=[Csrf])
def change_app(
    request: Request,
    db: Db,
    session: FullSession,
    slug: str,
    name: Annotated[str, Form(max_length=200)],
    marker: Annotated[str, Form(max_length=200)],
    retention_days: Annotated[int, Form(ge=1, le=3650)],
    log_min_level: Annotated[int, Form(ge=0, le=50)] = 20,
    log_entries_per_minute: Annotated[int, Form(ge=1, le=100_000)] = 600,
    log_megabytes_per_day: Annotated[int, Form(ge=1, le=10_000)] = 50,
):
    member = membership(db, session.user, slug, owner=True)
    name, marker = name.strip(), marker.strip()
    if not 1 <= len(name) <= 100 or not MARKER.fullmatch(marker):
        return settings_page(request, db, member, 400, error="Check the name and the marker.")
    app = member.app
    app.name, app.frame_marker, app.retention_days = name, marker, retention_days
    app.log_min_level, app.log_entries_per_minute = log_min_level, log_entries_per_minute
    app.log_bytes_per_day = log_megabytes_per_day * 1_000_000
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=saved")


@router.post("/apps/{slug}/key", dependencies=[Csrf])
def rotate_key(request: Request, db: Db, session: FullSession, slug: str):
    member = membership(db, session.user, slug, owner=True)
    require_confirmation(request, session)
    member.app.key = new_app_key()
    audit(db, "app key replaced", session.user, details=slug)
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=key")


@router.post("/apps/{slug}/delete", dependencies=[Csrf])
def delete_app(request: Request, db: Db, session: FullSession, slug: str, confirm: Annotated[str, Form()] = ""):
    member = membership(db, session.user, slug, owner=True)
    require_confirmation(request, session)
    if confirm.strip() != slug:
        return settings_page(request, db, member, 400, error="Type the short name of the app to delete it.")
    audit(db, "app deleted", session.user, details=slug)
    db.delete(member.app)
    db.commit()
    return redirect("/apps?done=deleted")


@router.post("/apps/{slug}/invites", dependencies=[Csrf])
def invite(
    request: Request,
    db: Db,
    session: FullSession,
    slug: str,
    email: Annotated[str, Form(max_length=254)],
    role: Annotated[str, Form()] = "member",
):
    member = membership(db, session.user, slug, owner=True)
    email = email.strip().lower()
    if "@" not in email or any(character.isspace() for character in email) or role not in ("owner", "member"):
        return settings_page(request, db, member, 400, error="Enter an e-mail address and a role.")
    existing = find_user(db, email)
    if existing is not None and db.get(Membership, (member.app_id, existing.id)) is not None:
        return settings_page(request, db, member, 400, error="This person is a member already.")
    if not request.app.state.limits.invites.allows(str(session.user_id)):
        return settings_page(request, db, member, 429, error="Too many invitations. Try again later.")
    token = new_token()
    db.add(Invite(token_hash=token_hash(token), email=email, app_id=member.app_id, role=role,
                  invited_by=session.user_id, expires_at=utcnow() + INVITE_TIME))  # fmt: skip
    audit(db, "invited", session.user, details=f"{email} to {slug} as {role}")
    db.commit()
    link = f"{request.app.state.settings.public_url}/invite/{token}"
    if not mail_ready(request):
        text = f"Give this link to {email}, and only to them: it lets them join {member.app.name}, once, within 7 days."
        if existing is not None:
            text += " They have an account, so the invitation also waits for them on their Apps page."
        return show_link(request, "Invitation", text, link, f"/apps/{slug}/settings")
    send_mail(
        request,
        email,
        f"Crashdesk: invitation to {member.app.name}",
        f"{session.user.email} invites you to see the crash reports and logs of {member.app.name} on Crashdesk.\n\n"
        f"Accept within 7 days: {link}\n",
    )
    return redirect(f"/apps/{slug}/settings?done=invited")


@router.post("/apps/{slug}/invites/{invite_id}/cancel", dependencies=[Csrf])
def cancel_invite(db: Db, session: FullSession, slug: str, invite_id: int):
    member = membership(db, session.user, slug, owner=True)
    row = db.get(Invite, invite_id)
    if row is not None and row.app_id == member.app_id:
        db.delete(row)
        db.commit()
    return redirect(f"/apps/{slug}/settings")


def owners(db: Session, app_id: int) -> int:
    return db.scalar(
        select(func.count()).select_from(Membership).where(Membership.app_id == app_id, Membership.role == "owner")
    )


@router.post("/apps/{slug}/members/{user_id}/role", dependencies=[Csrf])
def change_role(request: Request, db: Db, session: FullSession, slug: str, user_id: int, role: Annotated[str, Form()]):
    member = membership(db, session.user, slug, owner=True)
    other = db.get(Membership, (member.app_id, user_id))
    if other is None or role not in ("owner", "member"):
        raise HTTPException(404)
    if other.role == "owner" and role == "member" and owners(db, member.app_id) <= 1:
        return settings_page(request, db, member, 400, error="An app needs at least one owner.")
    other.role = role
    audit(db, "role changed", session.user, details=f"{other.user.email} in {slug}: {role}")
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=saved")


@router.post("/apps/{slug}/members/{user_id}/remove", dependencies=[Csrf])
def remove_member(request: Request, db: Db, session: FullSession, slug: str, user_id: int):
    """Owners remove others; everyone can leave."""
    member = membership(db, session.user, slug, owner=user_id != session.user_id)
    other = db.get(Membership, (member.app_id, user_id))
    if other is None:
        raise HTTPException(404)
    if other.role == "owner" and owners(db, member.app_id) <= 1:
        return settings_page(request, db, member, 400, error="An app needs at least one owner: delete it instead.")
    audit(db, "member removed", session.user, details=f"{other.user.email} from {slug}")
    db.delete(other)
    db.commit()
    return redirect("/apps?done=left" if user_id == session.user_id else f"/apps/{slug}/settings?done=removed")

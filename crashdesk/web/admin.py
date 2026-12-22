"""Admin panel: users (lock, password reset link, 2FA reset, admin role), registration and the audit log.
Every change needs a fresh confirmation and is written to the audit log."""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from crashdesk import server_settings
from crashdesk.db import utcnow
from crashdesk.manage import reset_second_factors
from crashdesk.models import App, AuditEntry, Invite, Membership, Passkey, User, WebSession
from crashdesk.security.mail import Mail
from crashdesk.security.tokens import new_token, token_hash
from crashdesk.web.apps import INVITE_TIME
from crashdesk.web.auth import HANDED_RESET_TIME, new_reset_link, send_reset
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

PAGE = 50

router = APIRouter(prefix="/admin")


def admin_session(session: FullSession) -> FullSession:
    if not session.user.is_admin:
        raise HTTPException(404)  # the panel does not exist for others
    return session


AdminSession = Annotated[FullSession, Depends(admin_session)]


def confirmed(request: Request, session: AdminSession) -> AdminSession:
    require_confirmation(request, session)
    return session


# For changes: CSRF, admin, fresh confirmation
Change = Annotated[FullSession, Depends(confirmed)]
Csrf = Depends(check_csrf)


def two_factor_kind(user: User, passkeys: int) -> str:
    kinds = []
    if user.totp_enabled_at is not None:
        kinds.append("app")
    if passkeys:
        kinds.append(f"{passkeys} passkey{'s' if passkeys > 1 else ''}")
    return ", ".join(kinds) or "not set up"


@router.get("")
def users(request: Request, db: Db, session: AdminSession, q: str = "", page: int = 0, done: str = ""):
    return users_page(request, db, q=q, page=page, done=done)


def users_page(request: Request, db: Session, q: str = "", page: int = 0, done: str = "", **extra):
    page = max(0, min(page, 10000))
    apps = select(func.count()).where(Membership.user_id == User.id).scalar_subquery()
    passkeys = select(func.count()).where(Passkey.user_id == User.id).scalar_subquery()
    query = select(User, apps, passkeys)
    if q.strip():
        query = query.where(User.email.contains(q.strip().lower(), autoescape=True))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(query.order_by(User.created_at.desc(), User.id).limit(PAGE).offset(page * PAGE)).all()
    people = [
        {"user": user, "apps": app_count, "second": two_factor_kind(user, keys)} for user, app_count, keys in rows
    ]
    return render(
        request,
        "admin/users.html",
        people=people,
        total=total,
        q=q,
        page=page,
        pages=(total + PAGE - 1) // PAGE,
        registration=server_settings.get(db, "registration"),
        registration_message=server_settings.get(db, "registration_message"),
        email_confirmation=server_settings.get(db, "email_confirmation") == "on",
        smtp=request.app.state.settings,
        mail_ready=mail_ready(request),
        done=done,
        **extra,
    )


def target(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404)
    return user


def other_unlocked_admins(db: Session, user: User) -> int:
    return db.scalar(
        select(func.count()).select_from(User).where(User.is_admin, User.is_locked.is_(False), User.id != user.id)
    )


@router.post("/users/{user_id}/lock", dependencies=[Csrf])
def lock(request: Request, db: Db, session: Change, user_id: int):
    user = target(db, user_id)
    if user.id == session.user_id:
        return redirect("/admin?done=not-yourself")
    if user.is_admin and other_unlocked_admins(db, user) == 0:
        return redirect("/admin?done=last-admin")
    user.is_locked = True
    db.execute(delete(WebSession).where(WebSession.user_id == user.id))
    audit(db, "account locked", user, actor=session.user)
    db.commit()
    return redirect("/admin?done=locked")


@router.post("/users/{user_id}/unlock", dependencies=[Csrf])
def unlock(db: Db, session: Change, user_id: int):
    user = target(db, user_id)
    user.is_locked = False
    audit(db, "account unlocked", user, actor=session.user)
    db.commit()
    return redirect("/admin?done=unlocked")


@router.post("/users/{user_id}/reset-password", dependencies=[Csrf])
def reset_password(request: Request, db: Db, session: Change, user_id: int):
    """Sends the user a link: admins never see or set passwords. Without SMTP the admin gets the link to pass on."""
    user = target(db, user_id)
    if not mail_ready(request):
        audit(db, "password reset link shown to admin", user, actor=session.user)
        link = new_reset_link(db, request.app.state.settings.public_url, user, HANDED_RESET_TIME)
        text = f"Give this link to {user.email}, and only to them: it sets a new password, once, within 24 hours."
        return show_link(request, "Password link", text, link, "/admin")
    audit(db, "password reset link sent", user, actor=session.user)
    send_reset(request, db, user, by_admin=True)
    return redirect("/admin?done=reset-sent")


@router.post("/users/{user_id}/reset-2fa", dependencies=[Csrf])
def reset_2fa(request: Request, db: Db, session: Change, user_id: int):
    user = target(db, user_id)
    if user.id == session.user_id:
        return redirect("/admin?done=not-yourself")
    reset_second_factors(db, user)
    audit(db, "2FA reset", user, actor=session.user)
    db.commit()
    send_mail(
        request,
        user.email,
        "Crashdesk: your second login step was reset",
        "The server's admin removed your authenticator app, passkeys and recovery codes, as you asked. "
        "Set up a new second step at your next login.\n\nIf you did not ask for this, tell the admin right away.\n",
    )
    return redirect("/admin?done=2fa-reset")


@router.post("/users/{user_id}/admin", dependencies=[Csrf])
def set_admin(db: Db, session: Change, user_id: int, admin: Annotated[bool, Form()]):
    user = target(db, user_id)
    if not admin and user.id == session.user_id:
        return redirect("/admin?done=not-yourself")
    user.is_admin = admin
    audit(db, "made admin" if admin else "admin role removed", user, actor=session.user)
    db.commit()
    return redirect("/admin?done=saved")


@router.post("/registration", dependencies=[Csrf])
def registration(
    db: Db,
    session: Change,
    mode: Annotated[str, Form()],
    message: Annotated[str, Form(max_length=500)] = "",
    email_confirmation: Annotated[bool, Form()] = False,
):
    if mode not in server_settings.REGISTRATION_MODES:
        raise HTTPException(400)
    server_settings.put(db, "registration", mode)
    server_settings.put(db, "registration_message", message.strip())
    server_settings.put(db, "email_confirmation", "on" if email_confirmation else "off")
    details = f"{message.strip()} (e-mail confirmation {'on' if email_confirmation else 'off'})".strip()
    audit(db, "registration " + mode, None, actor=session.user, details=details)
    db.commit()
    return redirect("/admin?done=saved")


@router.post("/invite", dependencies=[Csrf])
def invite(request: Request, db: Db, session: Change, email: Annotated[str, Form(max_length=254)]):
    """An account invitation (without an app), the way in while registration is closed."""
    email = email.strip().lower()
    if "@" not in email or any(character.isspace() for character in email):
        return redirect("/admin?done=bad-email")
    if find_user(db, email) is not None:
        return redirect("/admin?done=exists")
    token = new_token()
    db.add(Invite(token_hash=token_hash(token), email=email, invited_by=session.user_id,
                  expires_at=utcnow() + INVITE_TIME))  # fmt: skip
    audit(db, "invited to the server", None, actor=session.user, details=email)
    db.commit()
    link = f"{request.app.state.settings.public_url}/invite/{token}"
    if not mail_ready(request):
        text = f"Give this link to {email}, and only to them: it creates their account, once, within 7 days."
        return show_link(request, "Invitation", text, link, "/admin")
    send_mail(
        request,
        email,
        "Crashdesk: invitation",
        f"{session.user.email} invites you to create an account on Crashdesk.\n\nAccept within 7 days: {link}\n",
    )
    return redirect("/admin?done=invited")


@router.get("/audit")
def audit_log(request: Request, db: Db, session: AdminSession, q: str = "", page: int = 0):
    page = max(0, min(page, 10000))
    query = select(AuditEntry)
    if q.strip():
        people = select(User.id).where(User.email.contains(q.strip().lower(), autoescape=True))
        query = query.where(or_(AuditEntry.user_id.in_(people), AuditEntry.actor_id.in_(people)))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    entries = db.scalars(
        query.order_by(AuditEntry.at.desc(), AuditEntry.id.desc()).limit(PAGE).offset(page * PAGE)
    ).all()
    ids = {entry.user_id for entry in entries} | {entry.actor_id for entry in entries}
    found = db.execute(select(User.id, User.email).where(User.id.in_(ids - {None}))).all() if ids else []
    emails = {row.id: row.email for row in found}
    return render(request, "admin/audit.html", entries=entries, emails=emails, total=total, q=q, page=page,
                  pages=(total + PAGE - 1) // PAGE)  # fmt: skip


@router.post("/test-mail", dependencies=[Csrf])
def test_mail(request: Request, db: Db, session: AdminSession, to: Annotated[str, Form(max_length=254)] = ""):
    """Sends a mail right away and shows what went wrong, to check the SMTP settings."""
    to = to.strip() or session.user.email
    if "@" not in to or any(character.isspace() for character in to):
        return users_page(request, db, mail_error="That is not an e-mail address.")
    if not request.app.state.limits.invites.allows(f"test-mail {session.user_id}"):
        return users_page(request, db, mail_error="Too many test mails. Try again later.")
    error = request.app.state.mailer.deliver(
        Mail(
            to=to,
            subject="Crashdesk test mail",
            text=f"E-mail from Crashdesk at {request.app.state.settings.public_url} works.\n\n"
            f"Sent by {session.user.email} from the admin panel.\n",
        )
    )
    audit(db, "test mail sent" if error is None else "test mail failed", None, actor=session.user, details=to)
    db.commit()
    if error is not None:
        return users_page(request, db, mail_error=error)
    return users_page(request, db, mail_sent=to)


def sole_owned_apps(db: Session, user: User) -> list[App]:
    """Apps where this user is the only owner: they would have no owner left."""
    others = (
        select(Membership.app_id).where(Membership.role == "owner", Membership.user_id != user.id).scalar_subquery()
    )
    return list(
        db.scalars(
            select(App)
            .join(Membership)
            .where(Membership.user_id == user.id, Membership.role == "owner", App.id.not_in(others))
            .order_by(App.name)
        )
    )


def delete_page(request: Request, db: Session, user: User, status_code: int = 200, **context):
    memberships = db.scalars(select(Membership).where(Membership.user_id == user.id)).all()
    return render(request, "admin/delete_user.html", status_code=status_code, account=user,
                  sole=sole_owned_apps(db, user), memberships=memberships, **context)  # fmt: skip


@router.get("/users/{user_id}/delete")
def delete_user_page(request: Request, db: Db, session: AdminSession, user_id: int):
    user = target(db, user_id)
    if user.id == session.user_id:
        return redirect("/admin?done=not-yourself")
    return delete_page(request, db, user)


@router.post("/users/{user_id}/delete", dependencies=[Csrf])
def delete_user(
    request: Request,
    db: Db,
    session: Change,
    user_id: int,
    confirm: Annotated[str, Form(max_length=254)] = "",
    with_apps: Annotated[bool, Form()] = False,
):
    """Deletes the account and everything that is only its own: sessions, second factors, API tokens, memberships,
    alert e-mails. The audit log keeps its entries (the person's name in them is cleared)."""
    user = target(db, user_id)
    if user.id == session.user_id:
        return redirect("/admin?done=not-yourself")
    if user.is_admin and other_unlocked_admins(db, user) == 0:
        return redirect("/admin?done=last-admin")
    if confirm.strip().lower() != user.email:
        return delete_page(request, db, user, 400, error="Type the e-mail address of the account to delete it.")
    sole = sole_owned_apps(db, user)
    if sole and not with_apps:
        choose = "Choose to delete the apps they own alone too, or give them another owner first."
        return delete_page(request, db, user, 400, error=choose)
    email = user.email
    for app in sole:
        audit(db, "app deleted", None, actor=session.user, details=f"{app.slug} (with the account {email})")
        db.delete(app)
    audit(db, "account deleted", None, actor=session.user, details=email)
    db.flush()
    db.execute(delete(User).where(User.id == user.id))  # the database removes what belongs to it
    db.commit()
    return redirect("/admin?done=user-deleted")

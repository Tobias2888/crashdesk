"""Login (password + second factor, or a passkey alone), logout, registration, e-mail confirmation, password reset
and invitations."""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from crashdesk import server_settings
from crashdesk.db import utcnow
from crashdesk.models import App, EmailToken, Invite, Membership, User, WebSession
from crashdesk.security import passkeys
from crashdesk.security.passwords import hash_password, needs_rehash, password_problem, verify_password
from crashdesk.security.tokens import new_token, token_hash
from crashdesk.web import factors
from crashdesk.web.core import (
    Db,
    FullSession,
    audit,
    check_csrf,
    client_address,
    current_session,
    end_session,
    find_user,
    is_secure,
    mail_ready,
    notify_security,
    redirect,
    render,
    safe_next,
    send_mail,
    start_session,
)

RESET_TIME = timedelta(minutes=30)
HANDED_RESET_TIME = timedelta(hours=24)  # links an admin passes on by hand
VERIFY_TIME = timedelta(hours=24)
CHALLENGE_COOKIE = "crashdesk_challenge"

router = APIRouter()
Csrf = Depends(check_csrf)


def limits(request: Request):
    return request.app.state.limits


def finish_login(request: Request, response: Response, db: Session, user: User) -> None:
    """Password and second factor (or a passkey) are done."""
    session = start_session(request, response, db, user, "full")
    session.confirmed_at = utcnow()
    user.last_login_at = utcnow()
    request.app.state.limits.second_factor.reset(str(user.id))
    db.commit()


def challenge_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        CHALLENGE_COOKIE,
        token,
        httponly=True,
        samesite="strict",
        secure=is_secure(request.app.state.settings),
        max_age=int(passkeys.CHALLENGE_TIME.total_seconds()),
        path="/",
    )


# ---- login ---------------------------------------------------------------------------------------------------------


@router.get("/login")
def login_page(request: Request, db: Db, next: str = "/", done: str = ""):
    session = current_session(request, db)
    if session is not None and session.stage == "full":
        return redirect(safe_next(next))
    return render(request, "login.html", next=safe_next(next), done=done)


@router.post("/login", dependencies=[Csrf])
def login(
    request: Request,
    db: Db,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form()] = "/",
):
    email = email.strip().lower()
    target = safe_next(next)

    def refuse(message: str, status_code: int = 400):
        return render(request, "login.html", status_code=status_code, error=message, email=email, next=target)

    if not limits(request).login_address.allows(client_address(request)) or not limits(request).login_account.allows(
        email
    ):
        return refuse("Too many attempts. Wait a few minutes and try again.", 429)
    user = find_user(db, email)
    if not verify_password(user.password_hash if user else None, password) or user is None:
        return refuse("Wrong e-mail address or password.")
    if user.is_locked:
        return refuse("This account is locked. Ask the server's admin.", 403)
    if user.must_confirm_email and mail_ready(request):
        return refuse("Confirm your e-mail address first: open the link in the mail we sent you.", 403)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    has_factor = factors.has_second_factor(user)
    response = redirect(("/login/second-factor?next=" if has_factor else "/account/setup?next=") + target)
    start_session(request, response, db, user, "second-factor" if has_factor else "setup")
    if not has_factor:
        user.last_login_at = utcnow()
    db.commit()
    return response


@router.get("/login/second-factor")
def second_factor_page(request: Request, db: Db, next: str = "/"):
    session = current_session(request, db)
    if session is None or session.stage != "second-factor":
        return redirect("/login")
    return render(request, "second_factor.html", account=session.user, next=safe_next(next))


@router.post("/login/second-factor", dependencies=[Csrf])
def second_factor(
    request: Request,
    db: Db,
    code: Annotated[str, Form(max_length=40)],
    next: Annotated[str, Form()] = "/",
):
    session = current_session(request, db)
    if session is None or session.stage != "second-factor":
        return redirect("/login")
    user = session.user
    if not limits(request).second_factor.allows(str(user.id)):
        response = redirect("/login?done=too-many")
        end_session(request, response, db)
        return response
    kind = factors.check_code(db, request.app.state.keys, user, code)
    if kind is None:
        db.rollback()
        return render(
            request, "second_factor.html", status_code=400, account=user, next=safe_next(next), error="Wrong code."
        )
    response = redirect(safe_next(next))
    finish_login(request, response, db, user)
    if kind == "recovery":
        left = factors.remaining_codes(db, user)
        audit(db, "recovery code used", user, details=f"{left} left")
        db.commit()
        notify_security(request, user, f"A recovery code was used to log in ({left} left)")
        if left <= 3:
            response.headers["location"] = "/account?done=few-codes"
    return response


@router.post("/login/passkey/options", dependencies=[Csrf])
def passkey_login_options(request: Request, db: Db):
    session = current_session(request, db)
    user = session.user if session is not None and session.stage == "second-factor" else None
    options, token = passkeys.login_options(db, request.app.state.settings, user)
    response = Response(options, media_type="application/json")
    challenge_cookie(request, response, token)
    return response


@router.post("/login/passkey", dependencies=[Csrf])
async def passkey_login(request: Request):
    body = await request.body()
    if len(body) > 20000:
        return JSONResponse({"error": "Too large"}, status_code=413)
    with request.app.state.db.sessions() as db:
        if not limits(request).login_address.allows(client_address(request)):
            return JSONResponse({"error": "Too many attempts. Wait a few minutes."}, status_code=429)
        try:
            data = passkeys.parse_credential(body.decode("utf-8", "replace"))
            passkey = passkeys.authenticate(
                db, request.app.state.settings, request.cookies.get(CHALLENGE_COOKIE, ""), data.get("credential") or {}
            )
        except passkeys.PasskeyError as error:
            return JSONResponse({"error": str(error)}, status_code=400)
        user = passkey.user
        session = current_session(request, db)
        if session is not None and session.stage == "second-factor" and session.user_id != user.id:
            return JSONResponse({"error": "This passkey belongs to another account"}, status_code=400)
        if user.is_locked:
            return JSONResponse({"error": "This account is locked. Ask the server's admin."}, status_code=403)
        if user.must_confirm_email and mail_ready(request):
            return JSONResponse({"error": "Confirm your e-mail address first."}, status_code=403)
        response = JSONResponse({"redirect": safe_next(str(data.get("next") or "/"))})
        finish_login(request, response, db, user)
        response.delete_cookie(CHALLENGE_COOKIE, path="/")
        return response


@router.post("/logout", dependencies=[Csrf])
def logout(request: Request, db: Db):
    response = redirect("/login?done=logged-out")
    end_session(request, response, db)
    return response


# ---- registration --------------------------------------------------------------------------------------------------


def valid_invite(db: Session, token: str) -> Invite | None:
    invite = db.scalar(select(Invite).where(Invite.token_hash == token_hash(token))) if token else None
    if invite is None or invite.accepted_at is not None or invite.expires_at < utcnow():
        return None
    return invite


def accept_invite(db: Session, invite: Invite, user: User) -> None:
    if invite.app_id is not None:
        member = db.get(Membership, (invite.app_id, user.id))
        if member is None:
            db.add(Membership(app_id=invite.app_id, user_id=user.id, role=invite.role or "member"))
        # Other invitations to the same app must not bring them back after they were removed
        db.execute(
            delete(Invite).where(
                Invite.app_id == invite.app_id,
                Invite.email == invite.email,
                Invite.id != invite.id,
                Invite.accepted_at.is_(None),
            )
        )
    invite.accepted_at = utcnow()
    audit(db, "invite accepted", user, details=invite.app.name if invite.app else "account")


@router.get("/register")
def register_page(request: Request, db: Db, invite: str = ""):
    found = valid_invite(db, invite)
    mode = server_settings.get(db, "registration")
    return render(
        request,
        "register.html",
        mode=mode,
        message=server_settings.get(db, "registration_message"),
        invite=found,
        invite_token=invite if found else "",
    )


@router.post("/register", dependencies=[Csrf])
def register(
    request: Request,
    db: Db,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=256)],
    password_again: Annotated[str, Form(max_length=256)],
    invite: Annotated[str, Form()] = "",
):
    found = valid_invite(db, invite)
    mode = server_settings.get(db, "registration")
    email = (found.email if found else email).strip().lower()

    def refuse(message: str, status_code: int = 400):
        return render(
            request,
            "register.html",
            status_code=status_code,
            mode=mode,
            message=server_settings.get(db, "registration_message"),
            invite=found,
            invite_token=invite if found else "",
            email=email,
            error=message,
        )

    if found is None and mode != "open":
        return refuse("Registration is not open.", 403)
    if not limits(request).register.allows(client_address(request)):
        return refuse("Too many attempts. Try again later.", 429)
    if "@" not in email or len(email) < 3 or any(character.isspace() for character in email):
        return refuse("That is not an e-mail address.")
    if (problem := password_problem(password, email)) is not None:
        return refuse(problem)
    if password != password_again:
        return refuse("The passwords differ.")

    # Without SMTP nobody could ever confirm, so the setting only counts with it
    confirming = found is None and server_settings.get(db, "email_confirmation") == "on" and mail_ready(request)
    existing = find_user(db, email)
    if existing is not None:
        if found is not None:
            return refuse("There is an account with this e-mail address already: log in to accept the invitation.")
        if not confirming:
            # Without a mail to send, the form has to say it
            return refuse("There is an account with this e-mail address already. Log in, or ask the admin for help.")
        # Same answer as for a new account, so that the form does not tell who has an account
        send_mail(
            request,
            email,
            "Crashdesk: you already have an account",
            "Someone tried to register with your e-mail address. You already have an account: log in at "
            f"{request.app.state.settings.public_url}/login or reset your password there.\n",
        )
        return render(request, "message.html", title="Check your e-mail", text="We sent you a mail to continue.")

    user = User(email=email, password_hash=hash_password(password), password_changed_at=utcnow())
    db.add(user)
    db.flush()
    audit(db, "account created", user)
    if found is not None or not confirming:
        if found is not None:
            # The link proves the address if it came by mail, not if the inviter passed it on
            user.email_verified_at = utcnow() if mail_ready(request) else None
            accept_invite(db, found, user)
        response = redirect("/account/setup")
        start_session(request, response, db, user, "setup")
        db.commit()
        return response

    user.must_confirm_email = True
    token = new_token()
    db.add(
        EmailToken(user_id=user.id, purpose="verify", token_hash=token_hash(token), expires_at=utcnow() + VERIFY_TIME)
    )
    db.commit()
    send_mail(
        request,
        email,
        "Crashdesk: confirm your e-mail address",
        f"Open this link to confirm your e-mail address (valid for 24 hours):\n\n"
        f"{request.app.state.settings.public_url}/verify/{token}\n\nIf you did not register, ignore this mail.\n",
    )
    return render(request, "message.html", title="Check your e-mail", text="We sent you a mail to continue.")


def take_email_token(db: Session, token: str, purpose: str) -> EmailToken | None:
    row = db.scalar(select(EmailToken).where(EmailToken.token_hash == token_hash(token), EmailToken.purpose == purpose))
    if row is None or row.used_at is not None or row.expires_at < utcnow():
        return None
    return row


@router.get("/verify/{token}")
def verify_email(request: Request, db: Db, token: str):
    row = take_email_token(db, token, "verify")
    if row is None:
        return render(request, "message.html", status_code=400, title="Link expired", text="This link is not valid.")
    row.used_at = utcnow()
    user = db.get(User, row.user_id)
    user.email_verified_at = utcnow()
    user.must_confirm_email = False
    audit(db, "e-mail confirmed", user)
    db.commit()
    return redirect("/login?done=verified")


# ---- password reset ------------------------------------------------------------------------------------------------


@router.get("/forgot")
def forgot_page(request: Request):
    return render(request, "forgot.html", mail_ready=mail_ready(request))


@router.post("/forgot", dependencies=[Csrf])
def forgot(request: Request, db: Db, email: Annotated[str, Form(max_length=254)]):
    if not mail_ready(request):
        return render(request, "forgot.html", mail_ready=False)
    sent = render(
        request,
        "message.html",
        title="Check your e-mail",
        text="If there is an account with this address, it gets a link to set a new password (valid 30 minutes).",
    )
    if not limits(request).forgot.allows(client_address(request)) or not limits(request).forgot.allows(email.lower()):
        return sent  # the same answer: nothing about accounts can be learned here
    user = find_user(db, email)
    if user is None or user.is_locked:
        return sent
    send_reset(request, db, user)
    return sent


def new_reset_link(db: Session, public_url: str, user: User, valid: timedelta) -> str:
    """Older links of the user stop working."""
    db.execute(delete(EmailToken).where(EmailToken.user_id == user.id, EmailToken.purpose == "reset"))
    token = new_token()
    db.add(EmailToken(user_id=user.id, purpose="reset", token_hash=token_hash(token), expires_at=utcnow() + valid))
    db.commit()
    return f"{public_url}/reset/{token}"


def send_reset(request: Request, db: Session, user: User, by_admin: bool = False) -> None:
    link = new_reset_link(db, request.app.state.settings.public_url, user, RESET_TIME)
    reason = "The server's admin sent you" if by_admin else "Someone (hopefully you) asked for"
    send_mail(
        request,
        user.email,
        "Crashdesk: set a new password",
        f"{reason} a link to set a new password for {user.email}. It works once, for 30 minutes:\n\n"
        f"{link}\n\n"
        "If you did not ask for it, ignore this mail: your password stays as it is.\n",
    )


@router.get("/reset/{token}")
def reset_page(request: Request, db: Db, token: str):
    if take_email_token(db, token, "reset") is None:
        return render(request, "message.html", status_code=400, title="Link expired", text="Ask for a new link.")
    return render(request, "reset.html", token=token)


@router.post("/reset/{token}", dependencies=[Csrf])
def reset(
    request: Request,
    db: Db,
    token: str,
    password: Annotated[str, Form(max_length=256)],
    password_again: Annotated[str, Form(max_length=256)],
):
    row = take_email_token(db, token, "reset")
    if row is None:
        return render(request, "message.html", status_code=400, title="Link expired", text="Ask for a new link.")
    user = db.get(User, row.user_id)
    if (problem := password_problem(password, user.email)) is not None or password != password_again:
        return render(request, "reset.html", status_code=400, token=token, error=problem or "The passwords differ.")
    row.used_at = utcnow()
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    # A reset link that came by mail also proves the address
    if mail_ready(request):
        user.email_verified_at = user.email_verified_at or utcnow()
    user.must_confirm_email = False
    db.execute(delete(WebSession).where(WebSession.user_id == user.id))
    audit(db, "password reset", user)
    db.commit()
    notify_security(request, user, "Your password was changed with a reset link")
    return redirect("/login?done=reset")


# ---- invitations ---------------------------------------------------------------------------------------------------


def pending_invites(request: Request, db: Session, user: User) -> list[Invite]:
    """Open invitations to apps that the user can accept without the link, the newest per app.

    Anyone can register with any address, so the address alone is not enough: it must be confirmed. Where no mail can
    confirm it, the account must be older than the invitation, so that nobody can register to grab one."""
    if user.email_verified_at is None and mail_ready(request):
        return []
    query = (
        select(Invite)
        .join(App)
        .where(
            Invite.email == user.email,
            Invite.accepted_at.is_(None),
            Invite.expires_at > utcnow(),
            Invite.app_id.not_in(select(Membership.app_id).where(Membership.user_id == user.id)),
        )
        .order_by(App.name, Invite.id)
    )
    if user.email_verified_at is None:
        query = query.where(Invite.created_at >= user.created_at)
    return list({invite.app_id: invite for invite in db.scalars(query)}.values())


def own_invite(request: Request, db: Session, user: User, invite_id: int) -> Invite:
    invite = next((row for row in pending_invites(request, db, user) if row.id == invite_id), None)
    if invite is None:
        raise HTTPException(404)
    return invite


@router.post("/invitations/{invite_id}/accept", dependencies=[Csrf])
def accept_pending(request: Request, db: Db, session: FullSession, invite_id: int):
    invite = own_invite(request, db, session.user, invite_id)
    accept_invite(db, invite, session.user)
    db.commit()
    return redirect(f"/apps/{invite.app.slug}")


@router.post("/invitations/{invite_id}/decline", dependencies=[Csrf])
def decline_pending(request: Request, db: Db, session: FullSession, invite_id: int):
    invite = own_invite(request, db, session.user, invite_id)
    audit(db, "invite declined", session.user, details=invite.app.name)
    db.execute(
        delete(Invite).where(Invite.app_id == invite.app_id, Invite.email == invite.email, Invite.accepted_at.is_(None))
    )
    db.commit()
    return redirect("/apps?done=declined")


@router.get("/invite/{token}")
def invite_page(request: Request, db: Db, token: str):
    invite = valid_invite(db, token)
    if invite is None:
        return render(request, "message.html", status_code=400, title="Invitation expired", text="Ask for a new one.")
    session = current_session(request, db)
    if session is None or session.stage != "full":
        if find_user(db, invite.email) is not None:
            return redirect(f"/login?next=/invite/{token}")
        return redirect(f"/register?invite={token}")
    return render(request, "invite.html", invite=invite, token=token, matches=session.user.email == invite.email)


@router.post("/invite/{token}", dependencies=[Csrf])
def invite_accept(request: Request, db: Db, token: str):
    invite = valid_invite(db, token)
    session = current_session(request, db)
    if invite is None or session is None or session.stage != "full" or session.user.email != invite.email:
        return render(request, "message.html", status_code=400, title="Invitation not valid", text="Ask for a new one.")
    accept_invite(db, invite, session.user)
    db.commit()
    return redirect(f"/apps/{invite.app.slug}" if invite.app else "/")

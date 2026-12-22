"""The account page: second factors (TOTP, passkeys, recovery codes), password, sessions and API tokens."""

import json
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from crashdesk.db import utcnow
from crashdesk.models import ApiToken, App, AuditEntry, Membership, Passkey, User, WebSession
from crashdesk.security import passkeys, totp
from crashdesk.security.passwords import hash_password, password_problem, verify_password
from crashdesk.security.tokens import new_token, token_hash
from crashdesk.web import factors
from crashdesk.web.auth import CHALLENGE_COOKIE, challenge_cookie
from crashdesk.web.core import (
    Db,
    FullSession,
    SetupSession,
    audit,
    check_csrf,
    is_confirmed,
    notify_security,
    redirect,
    render,
    require_confirmation,
    safe_next,
    start_session,
)

router = APIRouter(prefix="/account")
Csrf = Depends(check_csrf)
NAME_LIMIT = 60
ACTIVITY = 20  # newest security-relevant changes shown on the account page


def keys(request: Request):
    return request.app.state.keys


def upgrade_after_first_factor(request: Request, response: Response, db: Session, session: WebSession) -> None:
    """The first second factor is set up: recovery codes are made, and the session may now see everything."""
    user = session.user
    codes = factors.new_codes(db, keys(request), user)
    if session.stage == "setup":
        session = start_session(request, response, db, user, "full")
        session.confirmed_at = utcnow()
    session.pending_codes = keys(request).encrypt("\n".join(codes))


def overview(request: Request, db: Session, session: WebSession, status_code: int = 200, **context):
    user = session.user
    sessions = db.scalars(
        select(WebSession).where(WebSession.user_id == user.id).order_by(WebSession.last_seen_at.desc())
    ).all()
    tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == user.id).order_by(ApiToken.created_at)).all()
    apps = db.scalars(select(App).join(Membership).where(Membership.user_id == user.id).order_by(App.name)).all()
    activity = db.scalars(
        select(AuditEntry)
        .where(AuditEntry.user_id == user.id)
        .order_by(AuditEntry.at.desc(), AuditEntry.id.desc())
        .limit(ACTIVITY)
    ).all()
    return render(
        request,
        "account/index.html",
        status_code=status_code,
        account=user,
        remaining=factors.remaining_codes(db, user),
        sessions=sessions,
        tokens=tokens,
        apps=apps,
        activity=activity,
        now=utcnow(),
        **context,
    )


@router.get("")
def account(request: Request, db: Db, session: FullSession, done: str = ""):
    return overview(request, db, session, done=done)


# ---- first setup and confirmation ----------------------------------------------------------------------------------


@router.get("/setup")
def setup(request: Request, db: Db, session: SetupSession, next: str = "/"):
    if session.stage == "full" and factors.has_second_factor(session.user):
        return redirect(safe_next(next))
    return render(request, "account/setup.html", account=session.user, next=safe_next(next))


@router.get("/confirm")
def confirm_page(request: Request, session: FullSession, next: str = "/account"):
    return render(request, "account/confirm.html", account=session.user, next=safe_next(next, "/account"))


@router.post("/confirm", dependencies=[Csrf])
def confirm(
    request: Request,
    db: Db,
    session: FullSession,
    password: Annotated[str, Form(max_length=256)],
    code: Annotated[str, Form(max_length=40)] = "",
    next: Annotated[str, Form()] = "/account",
):
    user = session.user
    target = safe_next(next, "/account")
    if not request.app.state.limits.second_factor.allows(str(user.id)):
        return render(request, "account/confirm.html", status_code=429, account=user, next=target,
                      error="Too many attempts. Wait a few minutes.")  # fmt: skip
    if not verify_password(user.password_hash, password):
        return render(request, "account/confirm.html", status_code=400, account=user, next=target,
                      error="Wrong password.")  # fmt: skip
    if factors.check_code(db, keys(request), user, code) is None:
        db.rollback()
        return render(request, "account/confirm.html", status_code=400, account=user, next=target,
                      error="Wrong code.")  # fmt: skip
    session.confirmed_at = utcnow()
    db.commit()
    return redirect(target)


@router.post("/confirm/passkey", dependencies=[Csrf])
async def confirm_with_passkey(request: Request):
    """Confirmation with a passkey: the passkey stands for both password and second factor."""
    body = await request.body()
    with request.app.state.db.sessions() as db:
        from crashdesk.web.core import current_session

        session = current_session(request, db)
        if session is None or session.stage != "full":
            return JSONResponse({"error": "Not logged in"}, status_code=401)
        try:
            data = passkeys.parse_credential(body.decode("utf-8", "replace"))
            passkey = passkeys.authenticate(
                db, request.app.state.settings, request.cookies.get(CHALLENGE_COOKIE, ""), data.get("credential") or {}
            )
        except passkeys.PasskeyError as error:
            return JSONResponse({"error": str(error)}, status_code=400)
        if passkey.user_id != session.user_id:
            return JSONResponse({"error": "This passkey belongs to another account"}, status_code=400)
        session.confirmed_at = utcnow()
        db.commit()
        return JSONResponse({"redirect": safe_next(str(data.get("next") or "/account"), "/account")})


@router.post("/confirm/passkey/options", dependencies=[Csrf])
def confirm_options(request: Request, db: Db, session: FullSession):
    options, token = passkeys.login_options(db, request.app.state.settings, session.user)
    response = Response(options, media_type="application/json")
    challenge_cookie(request, response, token)
    return response


# ---- recovery codes ------------------------------------------------------------------------------------------------


@router.get("/recovery-codes")
def show_codes(request: Request, db: Db, session: FullSession):
    """New codes are shown exactly once."""
    if session.pending_codes is None:
        return redirect("/account")
    codes = (keys(request).decrypt(session.pending_codes) or "").split("\n")
    session.pending_codes = None
    db.commit()
    text = "Crashdesk recovery codes for " + session.user.email + "\n\n" + "\n".join(codes) + "\n"
    response = render(request, "account/recovery_codes.html", codes=codes, download=text)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/recovery-codes", dependencies=[Csrf])
def regenerate_codes(request: Request, db: Db, session: FullSession):
    require_confirmation(request, session)
    if not factors.has_second_factor(session.user):
        return redirect("/account/setup")
    codes = factors.new_codes(db, keys(request), session.user)
    session.pending_codes = keys(request).encrypt("\n".join(codes))
    audit(db, "new recovery codes", session.user)
    db.commit()
    notify_security(request, session.user, "New recovery codes were made (the old ones stopped working)")
    return redirect("/account/recovery-codes")


# ---- TOTP ----------------------------------------------------------------------------------------------------------


@router.get("/totp")
def totp_page(request: Request, db: Db, session: SetupSession, new: bool = False):
    user = session.user
    if session.stage == "full":
        require_confirmation(request, session)  # adding or replacing a factor on a secured account
    if user.totp_pending is None or new:
        user.totp_pending = keys(request).encrypt(totp.new_secret())
        db.commit()
    secret = keys(request).decrypt(user.totp_pending) or ""
    uri = totp.provisioning_uri(secret, user.email, "Crashdesk")
    return render(request, "account/totp.html", account=user, secret=secret, qr=totp.qr_svg(uri))


@router.post("/totp", dependencies=[Csrf])
def totp_enable(request: Request, db: Db, session: SetupSession, code: Annotated[str, Form(max_length=20)]):
    user = session.user
    replacing = user.totp_enabled_at is not None
    if session.stage == "full":
        require_confirmation(request, session)
    secret = keys(request).decrypt(user.totp_pending) if user.totp_pending else None
    step = totp.matching_step(secret, code, None) if secret else None
    if step is None:
        uri = totp.provisioning_uri(secret or "", user.email, "Crashdesk")
        return render(request, "account/totp.html", status_code=400, account=user, secret=secret,
                      qr=totp.qr_svg(uri), error="Wrong code: check the time on your phone and try again.")  # fmt: skip
    first = not factors.has_second_factor(user)
    user.totp_secret, user.totp_pending = user.totp_pending, None
    user.totp_enabled_at = utcnow()
    user.totp_last_step = step
    audit(db, "authenticator app replaced" if replacing else "authenticator app added", user)
    response = redirect("/account/recovery-codes" if first else "/account?done=totp")
    if first:
        upgrade_after_first_factor(request, response, db, session)
    db.commit()
    notify_security(request, user, "An authenticator app was " + ("replaced" if replacing else "added"))
    return response


@router.post("/totp/remove", dependencies=[Csrf])
def totp_remove(request: Request, db: Db, session: FullSession):
    require_confirmation(request, session)
    user = session.user
    if not user.passkeys:
        return overview(
            request, db, session, 400, error="Add a passkey first: an account always needs a second factor."
        )
    user.totp_secret = user.totp_pending = user.totp_enabled_at = user.totp_last_step = None
    audit(db, "authenticator app removed", user)
    db.commit()
    notify_security(request, user, "The authenticator app was removed")
    return redirect("/account?done=totp-removed")


# ---- passkeys ------------------------------------------------------------------------------------------------------


@router.post("/passkeys/options", dependencies=[Csrf])
def passkey_options(request: Request, db: Db, session: SetupSession):
    if session.stage == "full" and not is_confirmed(session):
        return JSONResponse({"error": "confirm", "redirect": "/account/confirm?next=/account"}, status_code=403)
    options, token = passkeys.registration_options(db, request.app.state.settings, session.user)
    response = Response(options, media_type="application/json")
    challenge_cookie(request, response, token)
    return response


@router.post("/passkeys", dependencies=[Csrf])
async def passkey_add(request: Request):
    body = await request.body()
    if len(body) > 20000:
        return JSONResponse({"error": "Too large"}, status_code=413)
    with request.app.state.db.sessions() as db:
        from crashdesk.web.core import current_session

        session = current_session(request, db)
        if session is None or session.stage not in ("full", "setup"):
            return JSONResponse({"error": "Not logged in"}, status_code=401)
        if session.stage == "full" and not is_confirmed(session):
            return JSONResponse({"error": "confirm", "redirect": "/account/confirm?next=/account"}, status_code=403)
        user = session.user
        try:
            data = passkeys.parse_credential(body.decode("utf-8", "replace"))
            name = str(data.get("name") or "").strip()
            if not name or len(name) > NAME_LIMIT:
                raise passkeys.PasskeyError(f"Give the passkey a name (up to {NAME_LIMIT} characters)")
            first = not factors.has_second_factor(user)
            passkeys.register(db, request.app.state.settings, user, request.cookies.get(CHALLENGE_COOKIE, ""),
                              data.get("credential") or {}, name)  # fmt: skip
        except passkeys.PasskeyError as error:
            return JSONResponse({"error": str(error)}, status_code=400)
        audit(db, "passkey added", user, details=name)
        response = JSONResponse({"redirect": "/account/recovery-codes" if first else "/account?done=passkey"})
        if first:
            upgrade_after_first_factor(request, response, db, session)
        db.commit()
        response.delete_cookie(CHALLENGE_COOKIE, path="/")
        notify_security(request, user, f'A passkey "{name}" was added')
        return response


def own_passkey(db: Session, session: WebSession, passkey_id: int) -> Passkey | None:
    passkey = db.get(Passkey, passkey_id)
    return passkey if passkey is not None and passkey.user_id == session.user_id else None


@router.post("/passkeys/{passkey_id}/rename", dependencies=[Csrf])
def passkey_rename(
    request: Request, db: Db, session: FullSession, passkey_id: int, name: Annotated[str, Form(max_length=200)]
):
    passkey = own_passkey(db, session, passkey_id)
    name = name.strip()
    if passkey is None:
        return redirect("/account")
    if not name or len(name) > NAME_LIMIT:
        return overview(request, db, session, 400, error=f"A passkey's name needs 1 to {NAME_LIMIT} characters.")
    passkey.name = name
    db.commit()
    return redirect("/account?done=renamed")


@router.post("/passkeys/{passkey_id}/delete", dependencies=[Csrf])
def passkey_delete(request: Request, db: Db, session: FullSession, passkey_id: int):
    require_confirmation(request, session)
    passkey = own_passkey(db, session, passkey_id)
    if passkey is None:
        return redirect("/account")
    user = session.user
    if user.totp_enabled_at is None and len(user.passkeys) <= 1:
        last = "This is your last second factor: add an authenticator app or another passkey first."
        return overview(request, db, session, 400, error=last)
    name = passkey.name
    user.passkeys.remove(passkey)
    audit(db, "passkey removed", user, details=name)
    db.commit()
    notify_security(request, user, f'The passkey "{name}" was removed')
    return redirect("/account?done=passkey-removed")


# ---- password and sessions -----------------------------------------------------------------------------------------


@router.post("/password", dependencies=[Csrf])
def change_password(
    request: Request,
    db: Db,
    session: FullSession,
    current: Annotated[str, Form(max_length=256)],
    password: Annotated[str, Form(max_length=256)],
    password_again: Annotated[str, Form(max_length=256)],
):
    require_confirmation(request, session)
    user = session.user
    if not verify_password(user.password_hash, current):
        return overview(request, db, session, 400, error="The current password is wrong.")
    if (problem := password_problem(password, user.email)) is not None:
        return overview(request, db, session, 400, error=problem)
    if password != password_again:
        return overview(request, db, session, 400, error="The new passwords differ.")
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    db.execute(delete(WebSession).where(WebSession.user_id == user.id, WebSession.id != session.id))
    audit(db, "password changed", user)
    db.commit()
    notify_security(request, user, "Your password was changed")
    return redirect("/account?done=password")


@router.post("/sessions/{session_id}/end", dependencies=[Csrf])
def end_one_session(db: Db, session: FullSession, session_id: str):
    other = db.get(WebSession, session_id)
    if other is not None and other.user_id == session.user_id and other.id != session.id:
        db.delete(other)
        db.commit()
    return redirect("/account?done=session-ended")


@router.post("/sessions/end-others", dependencies=[Csrf])
def end_other_sessions(db: Db, session: FullSession):
    db.execute(delete(WebSession).where(WebSession.user_id == session.user_id, WebSession.id != session.id))
    audit(db, "other sessions ended", session.user)
    db.commit()
    return redirect("/account?done=sessions-ended")


# ---- API tokens ----------------------------------------------------------------------------------------------------


@router.post("/tokens", dependencies=[Csrf])
async def create_token(request: Request):
    form = await request.form()
    with request.app.state.db.sessions() as db:
        from crashdesk.web.core import current_session

        session = current_session(request, db)
        if session is None or session.stage != "full":
            return redirect("/login")
        user: User = session.user
        name = str(form.get("name", "")).strip()
        days = str(form.get("days", ""))
        wanted = {int(value) for value in form.getlist("apps") if str(value).isdigit()}
        mine = {member.app_id: member.app for member in user.memberships}
        if not name or len(name) > NAME_LIMIT:
            return overview(request, db, session, 400, error=f"Give the token a name (1 to {NAME_LIMIT} characters).")
        if not wanted or not wanted <= set(mine):
            return overview(request, db, session, 400, error="Choose the apps the token may read.")
        if days not in ("", "7", "30", "90", "365"):
            return overview(request, db, session, 400, error="Choose how long the token works.")
        token = new_token("cd_")
        row = ApiToken(
            user_id=user.id,
            name=name,
            token_hash=token_hash(token),
            hint=token[:9],
            expires_at=utcnow() + timedelta(days=int(days)) if days else None,
            apps=[mine[app_id] for app_id in sorted(wanted)],
        )
        db.add(row)
        audit(db, "API token created", user, details=json.dumps({"name": name, "apps": sorted(wanted)}))
        db.commit()
        response = overview(request, db, session, new_token=token, new_token_name=name)
        response.headers["Cache-Control"] = "no-store"
        return response


@router.post("/tokens/{token_id}/revoke", dependencies=[Csrf])
def revoke_token(db: Db, session: FullSession, token_id: int):
    row = db.get(ApiToken, token_id)
    if row is not None and row.user_id == session.user_id:
        audit(db, "API token revoked", session.user, details=row.name)
        db.delete(row)
        db.commit()
    return redirect("/account?done=token-revoked")

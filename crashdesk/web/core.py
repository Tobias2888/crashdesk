"""What every page needs: templates, the login session, CSRF protection and redirects."""

import hmac
import ipaddress
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from crashdesk.config import Settings
from crashdesk.db import utcnow
from crashdesk.models import AuditEntry, User, WebSession
from crashdesk.security.mail import Mail
from crashdesk.security.tokens import new_token, token_hash

SESSION_IDLE = timedelta(days=7)
SESSION_MAX = timedelta(days=30)
SECOND_FACTOR_TIME = timedelta(minutes=10)  # between password and code
CONFIRMATION_TIME = timedelta(minutes=10)  # how long a fresh confirmation lasts for sensitive changes
CSRF_COOKIE = "crashdesk_csrf"

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.globals["product"] = "Crashdesk"


def when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "never"


templates.env.filters["when"] = when


def browser_name(user_agent: str) -> str:
    """'Firefox on Windows' instead of the whole user-agent text."""
    browsers = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
                ("Safari/", "Safari"), ("curl/", "curl"))  # fmt: skip
    systems = (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"),
               ("Mac OS X", "macOS"), ("Linux", "Linux"))  # fmt: skip
    browser = next((name for mark, name in browsers if mark in user_agent), "")
    system = next((name for mark, name in systems if mark in user_agent), "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "unknown browser"


templates.env.filters["browser"] = browser_name


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


def session_cookie_name(settings: Settings) -> str:
    # __Host- cookies are only accepted over https, bound to this host and path /
    return "__Host-crashdesk" if settings.public_url.startswith("https://") else "crashdesk_session"


def is_secure(settings: Settings) -> bool:
    return settings.public_url.startswith("https://")


def get_db(request: Request):
    with request.app.state.db.sessions() as session:
        yield session


Db = Annotated[Session, Depends(get_db)]


def network_of(address: str) -> str:
    """The address with its last part hidden: enough to tell networks apart, not to point at one device."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if ip.version == 4:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False).network_address).rsplit(".", 1)[0] + ".x"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address) + "/48"


def client_address(request: Request) -> str:
    from crashdesk.ingest import client_address as address

    return address(request)


# ---- CSRF: a random cookie that every form and script request must repeat ----------------------------------------


def csrf_token(request: Request) -> str:
    token = getattr(request.state, "csrf", None)
    if token is None:
        token = request.cookies.get(CSRF_COOKIE) or new_token()
        request.state.csrf = token
    return token


async def check_csrf(request: Request) -> None:
    """For every state-changing request of the web UI. The Origin must be ours, and the form field or header must
    repeat the cookie."""
    settings: Settings = request.app.state.settings
    origin = request.headers.get("origin") or request.headers.get("referer")
    if origin:
        parts = urlsplit(origin)
        expected = urlsplit(settings.public_url)
        if (parts.scheme, parts.netloc) != (expected.scheme, expected.netloc):
            raise HTTPException(403, "Wrong origin")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    sent = request.headers.get("x-csrf-token")
    if sent is None and request.headers.get("content-type", "").startswith(
        ("application/x-www-form-urlencoded", "multipart/form-data")
    ):
        sent = str((await request.form()).get("csrf", ""))
    if not cookie or not sent or not hmac.compare_digest(cookie, sent):
        raise HTTPException(403, "The form has expired. Go back, reload the page and try again.")


def remember_csrf(request: Request, response: Response) -> None:
    token = getattr(request.state, "csrf", None)
    if token and request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(
            CSRF_COOKIE, token, httponly=True, samesite="strict", secure=is_secure(request.app.state.settings), path="/"
        )


# ---- login sessions ------------------------------------------------------------------------------------------------


def start_session(request: Request, response: Response, db: Session, user: User, stage: str) -> WebSession:
    """A new session (and a new cookie) at every step up, so that a token seen before the login is worthless."""
    old = request.cookies.get(session_cookie_name(request.app.state.settings))
    if old:
        if (previous := db.get(WebSession, token_hash(old))) is not None:
            db.delete(previous)
    token = new_token()
    session = WebSession(
        id=token_hash(token),
        user_id=user.id,
        stage=stage,
        user_agent=request.headers.get("user-agent", "")[:300],
        network=network_of(client_address(request)),
    )
    db.add(session)
    response.set_cookie(
        session_cookie_name(request.app.state.settings),
        token,
        httponly=True,
        samesite="lax",
        secure=is_secure(request.app.state.settings),
        path="/",
        max_age=int(SESSION_MAX.total_seconds()),
    )
    return session


def end_session(request: Request, response: Response, db: Session) -> None:
    name = session_cookie_name(request.app.state.settings)
    token = request.cookies.get(name)
    if token and (session := db.get(WebSession, token_hash(token))) is not None:
        db.delete(session)
        db.commit()
    response.delete_cookie(name, path="/")


def current_session(request: Request, db: Session) -> WebSession | None:
    if hasattr(request.state, "web_session"):
        return request.state.web_session
    request.state.web_session = None
    token = request.cookies.get(session_cookie_name(request.app.state.settings))
    if not token:
        return None
    session = db.get(WebSession, token_hash(token))
    if session is None:
        return None
    now = utcnow()
    too_old = now - session.created_at > SESSION_MAX or now - session.last_seen_at > SESSION_IDLE
    unfinished = session.stage == "second-factor" and now - session.created_at > SECOND_FACTOR_TIME
    if too_old or unfinished or session.user.is_locked:
        db.delete(session)
        db.commit()
        return None
    if now - session.last_seen_at > timedelta(minutes=1):
        session.last_seen_at = now
        db.commit()
    request.state.web_session = session
    return session


def login_url(request: Request) -> str:
    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return "/login?next=" + quote(target, safe="")


def require_session(stages: tuple[str, ...]):
    def dependency(request: Request, db: Db) -> WebSession:
        session = current_session(request, db)
        if session is None:
            raise Redirect(login_url(request))
        if session.stage not in stages:
            raise Redirect({"second-factor": "/login/second-factor", "setup": "/account/setup"}.get(session.stage, "/"))
        return session

    return dependency


# A fully logged-in user (password and second factor)
FullSession = Annotated[WebSession, Depends(require_session(("full",)))]
# Logged in, but maybe still without 2FA (only the setup pages accept this)
SetupSession = Annotated[WebSession, Depends(require_session(("full", "setup")))]


def is_confirmed(session: WebSession) -> bool:
    return session.confirmed_at is not None and utcnow() - session.confirmed_at < CONFIRMATION_TIME


def require_confirmation(request: Request, session: WebSession) -> None:
    """Sensitive changes: the user must have confirmed with password and second factor in the last minutes."""
    if not is_confirmed(session):
        referer = urlsplit(request.headers.get("referer", "")).path or "/account"
        raise Redirect("/account/confirm?next=" + quote(safe_next(referer), safe=""))


def safe_next(target: str | None, default: str = "/") -> str:
    """Only paths on this server, so that a link cannot send people elsewhere after the login."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return default
    return target


# ---- pages ---------------------------------------------------------------------------------------------------------


def render(request: Request, name: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    session = getattr(request.state, "web_session", None)
    context = {
        "request": request,
        "csrf": csrf_token(request),
        "user": session.user if session is not None and session.stage == "full" else None,
        "session": session,
        **context,
    }
    response = templates.TemplateResponse(request, name, context, status_code=status_code)
    remember_csrf(request, response)
    return response


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def audit(db: Session, action: str, user: User | None, actor: User | None = None, details: str = "") -> None:
    db.add(
        AuditEntry(
            action=action,
            user_id=user.id if user else None,
            actor_id=(actor or user).id if (actor or user) else None,
            details=details,
        )
    )


def send_mail(request: Request, to: str, subject: str, text: str) -> None:
    """Mails go out after the answer (BackgroundTasks would need every route to pass them on)."""
    request.app.state.mail_queue.submit(request.app.state.mailer.send, Mail(to=to, subject=subject, text=text))


def mail_ready(request: Request) -> bool:
    """Without SMTP, links are shown to the person who made them, to pass them on another way."""
    return request.app.state.mailer.is_configured


def show_link(request: Request, title: str, text: str, link: str, back: str) -> HTMLResponse:
    """The only time a link is seen: the database keeps just its hash."""
    return render(request, "link.html", title=title, text=text, link=link, back=back)


def notify_security(request: Request, user: User, what: str) -> None:
    send_mail(
        request,
        user.email,
        f"Crashdesk: {what}",
        f"Hello,\n\n{what} on your Crashdesk account {user.email}.\n\n"
        f"If this was not you, change your password at {request.app.state.settings.public_url}/account right away and "
        "tell the server's admin.\n",
    )


def find_user(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.strip().lower()))

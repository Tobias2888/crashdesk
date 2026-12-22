"""Alert settings of an app (owners): rules, targets, a test per target."""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from crashdesk.alerts import FORMATS, KINDS, Alert, WebhookError, check_webhook_url
from crashdesk.db import utcnow
from crashdesk.models import AlertRule, AlertTarget, Membership
from crashdesk.security.mail import Mail
from crashdesk.security.tokens import new_token
from crashdesk.web.apps import membership, settings_page
from crashdesk.web.core import Db, FullSession, audit, check_csrf, mail_ready, redirect

MAX_RULES = 30
MAX_TARGETS = 20

router = APIRouter(prefix="/apps/{slug}/alerts")
Csrf = Depends(check_csrf)


def count(db: Session, table, app_id: int) -> int:
    return db.scalar(select(func.count()).select_from(table).where(table.app_id == app_id))


@router.post("/rules", dependencies=[Csrf])
def add_rule(
    request: Request,
    db: Db,
    session: FullSession,
    slug: str,
    kind: Annotated[str, Form()],
    threshold: Annotated[str, Form(max_length=10)] = "",
    query: Annotated[str, Form(max_length=200)] = "",
):
    member = membership(db, session.user, slug, owner=True)
    error = None
    if kind not in KINDS:
        error = "Choose what to be told about."
    elif kind in ("crash_rate", "error_rate") and not (threshold.isdigit() and 0 < int(threshold) <= 1_000_000):
        error = "Enter how many per hour (1 to 1 000 000)."
    elif kind == "log_match" and len(query.strip()) < 3:
        error = "Enter at least 3 characters the log line must contain."
    elif kind not in ("log_match",) and db.scalar(
        select(AlertRule.id).where(AlertRule.app_id == member.app_id, AlertRule.kind == kind)
    ):
        error = "This rule exists already: delete it first to change it."
    elif count(db, AlertRule, member.app_id) >= MAX_RULES:
        error = f"An app has at most {MAX_RULES} rules."
    if error:
        return settings_page(request, db, member, 400, error=error)
    db.add(AlertRule(app_id=member.app_id, kind=kind, query=query.strip() if kind == "log_match" else "",
                     threshold=int(threshold) if kind in ("crash_rate", "error_rate") else None))  # fmt: skip
    audit(db, "alert rule added", session.user, details=f"{slug}: {kind} {threshold}{query}")
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=saved#alerts")


@router.post("/rules/{rule_id}/delete", dependencies=[Csrf])
def delete_rule(db: Db, session: FullSession, slug: str, rule_id: int):
    member = membership(db, session.user, slug, owner=True)
    rule = db.get(AlertRule, rule_id)
    if rule is None or rule.app_id != member.app_id:
        raise HTTPException(404)
    db.delete(rule)
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=removed#alerts")


@router.post("/targets", dependencies=[Csrf])
def add_target(
    request: Request,
    db: Db,
    session: FullSession,
    slug: str,
    kind: Annotated[str, Form()],
    user_id: Annotated[str, Form(max_length=12)] = "",
    url: Annotated[str, Form(max_length=500)] = "",
    format: Annotated[str, Form()] = "json",
):
    member = membership(db, session.user, slug, owner=True)
    if count(db, AlertTarget, member.app_id) >= MAX_TARGETS:
        return settings_page(request, db, member, 400, error=f"An app has at most {MAX_TARGETS} alert targets.")
    if kind == "email":
        if not mail_ready(request):
            return settings_page(request, db, member, 400, error="This server sends no e-mail: add a webhook instead.")
        other = db.get(Membership, (member.app_id, int(user_id))) if user_id.isdigit() else None
        if other is None:
            return settings_page(request, db, member, 400, error="Choose a member of the app.")
        if db.scalar(
            select(AlertTarget.id).where(AlertTarget.app_id == member.app_id, AlertTarget.user_id == other.user_id)
        ):
            return settings_page(request, db, member, 400, error="This member gets alerts already.")
        target = AlertTarget(app_id=member.app_id, kind="email", user_id=other.user_id)
        details = other.user.email
    elif kind == "webhook":
        url = url.strip()
        if format not in FORMATS:
            return settings_page(request, db, member, 400, error="Choose the format of the webhook.")
        try:
            check_webhook_url(url, request.app.state.settings.allow_private_webhooks)
        except WebhookError as error:
            return settings_page(request, db, member, 400, error=str(error))
        target = AlertTarget(app_id=member.app_id, kind="webhook", url=url, format=format,
                             secret=request.app.state.keys.encrypt(new_token()))  # fmt: skip
        details = url
    else:
        raise HTTPException(400)
    db.add(target)
    audit(db, "alert target added", session.user, details=f"{slug}: {details}")
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=saved#alerts")


def own_target(db: Session, app_id: int, target_id: int) -> AlertTarget:
    target = db.get(AlertTarget, target_id)
    if target is None or target.app_id != app_id:
        raise HTTPException(404)
    return target


@router.post("/targets/{target_id}/delete", dependencies=[Csrf])
def delete_target(db: Db, session: FullSession, slug: str, target_id: int):
    member = membership(db, session.user, slug, owner=True)
    target = own_target(db, member.app_id, target_id)
    audit(db, "alert target removed", session.user, details=f"{slug}: {target.url or target.user_id}")
    db.delete(target)
    db.commit()
    return redirect(f"/apps/{slug}/settings?done=removed#alerts")


@router.post("/targets/{target_id}/test", dependencies=[Csrf])
def test_target(request: Request, db: Db, session: FullSession, slug: str, target_id: int):
    """Sends a test alert right away and shows the result."""
    member = membership(db, session.user, slug, owner=True)
    target = own_target(db, member.app_id, target_id)
    if not request.app.state.limits.invites.allows(f"alert test {session.user_id}"):
        return settings_page(request, db, member, 429, error="Too many tests. Try again later.")
    app = member.app
    text = f"Sent by {session.user.email} to try this target."
    link = f"{request.app.state.settings.public_url}/apps/{app.slug}"
    alert = Alert("test", app.slug, app.name, f"[{app.name}] Test alert", text, link, utcnow())
    if target.kind == "email":
        error = request.app.state.mailer.deliver(Mail(target.user.email, alert.title, f"{alert.text}\n\n{alert.url}\n"))
    else:
        error = request.app.state.alerts.deliver(target.id, alert, tries=(0,))
    db.expire_all()  # the test wrote its result in another session
    if error:
        return settings_page(request, db, member, 400, error=f"The test alert failed: {error}")
    return redirect(f"/apps/{slug}/settings?done=alert-sent#alerts")

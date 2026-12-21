"""Alerts: an app's rules decide when, its targets where (e-mail to members, webhooks).

Rules are checked where data arrives: a new crash problem or one that is back in a newer version when a crash is
stored, rates and text matches when log lines arrive. Each rule fires at most once per hour (new problems: each once,
at most 20 per hour and app). Sending happens in the background, webhooks with up to 3 tries."""

import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import time
from concurrent.futures import Executor
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

import httpx
from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from crashdesk.config import Settings
from crashdesk.crashes import Stored
from crashdesk.db import Database, utcnow
from crashdesk.logs import Batch
from crashdesk.models import AlertCounter, AlertRule, AlertTarget, App, Membership, Problem
from crashdesk.ratelimit import RateLimit
from crashdesk.security.mail import Mail, Mailer
from crashdesk.security.tokens import Keys

log = logging.getLogger("crashdesk.alerts")

KINDS = {
    "new_problem": "A new crash problem",
    "regression": "A crash is back in a newer version",
    "crash_rate": "More crashes per hour than",
    "error_rate": "More error lines per hour than",
    "log_match": "A log line contains",
}
FORMATS = ("json", "discord", "slack")
COOLDOWN = timedelta(hours=1)
TRIES = (0, 2, 10)  # seconds before each try
ERROR_LEVEL = 40


class WebhookError(ValueError):
    pass


@dataclass(frozen=True)
class Alert:
    kind: str
    app: str  # slug
    app_name: str
    title: str
    text: str
    url: str
    at: datetime

    def body(self, format_: str) -> dict:
        line = f"**{self.title}**\n{self.text}\n{self.url}" if format_ == "discord" else ""
        if format_ == "discord":
            return {"content": line[:1990]}
        if format_ == "slack":
            return {"text": f"*{self.title}*\n{self.text}\n<{self.url}>"}
        return {"event": self.kind, "app": self.app, "app_name": self.app_name, "title": self.title,
                "text": self.text, "url": self.url, "at": self.at.isoformat()}  # fmt: skip


def version_key(version: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return (0,)


def check_webhook_url(url: str, allow_private: bool) -> None:
    """https only, and only to public addresses: app owners must not reach the server's own network through it."""
    parts = urlsplit(url)
    if parts.scheme != "https" and not (allow_private and parts.scheme == "http"):
        raise WebhookError("The address must start with https://")
    if not parts.hostname or parts.username or parts.password or len(url) > 500:
        raise WebhookError("That is not a usable address")
    if allow_private:
        return
    try:
        addresses = {
            info[4][0] for info in socket.getaddrinfo(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)
        }
    except OSError as error:
        raise WebhookError(f"{parts.hostname} cannot be found") from error
    for address in addresses:
        if not ipaddress.ip_address(address.split("%")[0]).is_global:
            raise WebhookError(f"{parts.hostname} is not a public address")


class Alerts:
    def __init__(self, db: Database, settings: Settings, keys: Keys, mailer: Mailer, queue: Executor):
        self.db = db
        self.settings = settings
        self.keys = keys
        self.mailer = mailer
        self.queue = queue
        self.new_problems = RateLimit(20, 3600)
        self.client_factory = lambda: httpx.Client(timeout=10, follow_redirects=False)
        self.sleep = time.sleep

    # ---- where data arrives ----

    def after_crash(self, app: App, stored: Stored) -> None:
        with self.db.sessions() as session:
            rules = self._rules(session, app, ("new_problem", "regression", "crash_rate"))
            if not rules:
                return
            if "crash_rate" in rules:
                count = self._count(session, app, "crashes", 1)
                self._rate(session, app, rules["crash_rate"], count, "crashes")
            if stored.is_new_problem and ({"new_problem", "regression"} & set(rules)):
                problem = session.get(Problem, stored.problem_id)
                kind = "regression" if self._is_back(session, problem) else "new_problem"
                if kind in rules and self.new_problems.allows(str(app.id)):
                    verb = "back in" if kind == "regression" else "New crash in"
                    self.send(session, app, kind,
                              f"[{app.name}] {verb} {problem.version}: {problem.reason} at {problem.top_frame}",
                              problem.message or "No message.", f"/apps/{app.slug}/problems/{problem.id}")  # fmt: skip
            session.commit()

    def after_logs(self, app: App, batch: Batch) -> None:
        with self.db.sessions() as session:
            rules = self._rules(session, app, ("error_rate", "log_match"))
            if not rules:
                return
            kept = [entry for entry in batch.entries if entry["level"] >= app.log_min_level]
            if "error_rate" in rules:
                errors = sum(1 for entry in kept if entry["level"] >= ERROR_LEVEL)
                if errors:
                    count = self._count(session, app, "errors", errors)
                    self._rate(session, app, rules["error_rate"], count, "error lines")
            for rule in session.scalars(
                select(AlertRule).where(AlertRule.app_id == app.id, AlertRule.kind == "log_match")
            ):
                wanted = rule.query.lower()
                match = next((entry for entry in kept if wanted and wanted in entry["message"].lower()), None)
                if match is not None and self._claim(session, rule):
                    self.send(session, app, "log_match", f'[{app.name}] Log line with "{rule.query}"',
                              match["message"][:500], f"/apps/{app.slug}/logs?q={rule.query}")  # fmt: skip
            session.commit()

    # ---- rules ----

    def _rules(self, session: Session, app: App, kinds: tuple[str, ...]) -> dict[str, AlertRule]:
        rows = list(session.scalars(select(AlertRule).where(AlertRule.app_id == app.id, AlertRule.kind.in_(kinds))))
        return {row.kind: row for row in rows if row.kind != "log_match"} | (
            {"log_match": None} if any(row.kind == "log_match" for row in rows) else {}
        )

    def _count(self, session: Session, app: App, kind: str, amount: int) -> int:
        hour = utcnow().replace(minute=0, second=0, microsecond=0)
        return session.scalar(
            insert(AlertCounter)
            .values(app_id=app.id, kind=kind, hour=hour, count=amount)
            .on_conflict_do_update(
                index_elements=[AlertCounter.app_id, AlertCounter.kind, AlertCounter.hour],
                set_={"count": AlertCounter.count + amount},
            )
            .returning(AlertCounter.count)
        )

    def _rate(self, session: Session, app: App, rule: AlertRule, count: int, what: str) -> None:
        if rule.threshold is not None and count > rule.threshold and self._claim(session, rule):
            page = "logs?level=error" if what == "error lines" else ""
            title = f"[{app.name}] {count} {what} in this hour"
            text = f"More than {rule.threshold} {what} since the full hour."
            self.send(session, app, rule.kind, title, text, f"/apps/{app.slug}/{page}".rstrip("/"))

    def _claim(self, session: Session, rule: AlertRule) -> bool:
        """At most once per hour, also with several requests at the same moment."""
        now = utcnow()
        claimed = session.execute(
            update(AlertRule)
            .where(
                AlertRule.id == rule.id,
                or_(AlertRule.last_fired_at.is_(None), AlertRule.last_fired_at < now - COOLDOWN),
            )  # fmt: skip
            .values(last_fired_at=now)
            .returning(AlertRule.id)
        ).first()
        return claimed is not None

    def _is_back(self, session: Session, problem: Problem) -> bool:
        if not problem.signature:
            return False
        versions = session.scalars(
            select(Problem.version).where(
                Problem.app_id == problem.app_id, Problem.signature == problem.signature, Problem.id != problem.id
            )
        )
        return any(version_key(version) < version_key(problem.version) for version in versions)

    # ---- sending ----

    def send(self, session: Session, app: App, kind: str, title: str, text: str, path: str) -> None:
        alert = Alert(kind, app.slug, app.name, title, text, self.settings.public_url + path, utcnow())
        for target in session.scalars(select(AlertTarget).where(AlertTarget.app_id == app.id)):
            if target.kind == "email":
                member = session.get(Membership, (app.id, target.user_id)) if target.user_id else None
                if member is not None and not member.user.is_locked:
                    self.queue.submit(self.mailer.send, Mail(member.user.email, title, f"{text}\n\n{alert.url}\n"))
            else:
                self.queue.submit(self.deliver, target.id, alert)

    def deliver(self, target_id: int, alert: Alert, tries: tuple[float, ...] = TRIES) -> str | None:
        """Sends to one webhook with up to 3 tries; notes the result on the target. Returns the error, if any."""
        with self.db.sessions() as session:
            target = session.get(AlertTarget, target_id)
            if target is None:
                return "gone"
            body = json.dumps(alert.body(target.format)).encode()
            secret = self.keys.decrypt(target.secret) or ""
            signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            headers = {"Content-Type": "application/json", "User-Agent": "Crashdesk",
                       "X-Crashdesk-Event": alert.kind, "X-Crashdesk-Signature": f"sha256={signature}"}  # fmt: skip
            error = None
            for wait in tries:
                self.sleep(wait)
                try:
                    check_webhook_url(target.url, self.settings.allow_private_webhooks)
                    with self.client_factory() as client:
                        response = client.post(target.url, content=body, headers=headers)
                    if 200 <= response.status_code < 300:
                        error = None
                        break
                    error = f"Answer {response.status_code}"
                    if 400 <= response.status_code < 500 and response.status_code != 429:
                        break  # trying again does not help
                except WebhookError as problem:
                    error = str(problem)
                    break
                except httpx.HTTPError as problem:
                    error = f"{type(problem).__name__}: {problem}"[:300]
            now = utcnow()
            if error is None:
                target.last_sent_at = now
            else:
                target.last_error, target.last_error_at = error[:500], now
                log.warning("Webhook %s failed: %s", target.id, error)
            session.commit()
            return error

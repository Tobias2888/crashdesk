"""Command line: `crashdesk <command>`. In Docker: `docker compose exec crashdesk crashdesk <command>`."""

import argparse
import getpass
import re
import secrets
import sys

from sqlalchemy import delete, select

from crashdesk import migrate
from crashdesk.config import Settings
from crashdesk.db import Database, utcnow
from crashdesk.models import App, AuditEntry, Membership, Passkey, RecoveryCode, User, WebSession
from crashdesk.security.passwords import hash_password, password_problem

SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,48}[a-z0-9]")


def new_app_key() -> str:
    return secrets.token_urlsafe(24)


def serve(settings: Settings, options: argparse.Namespace) -> int:
    import uvicorn

    from crashdesk.main import create_app

    migrate.upgrade(settings.database_url)
    uvicorn.run(
        create_app(settings),
        host=options.host,
        port=options.port,
        proxy_headers=False,  # the sender's address is read by Crashdesk itself (BEHIND_PROXY)
        server_header=False,
        timeout_keep_alive=10,
    )
    return 0


def create_admin(settings: Settings, options: argparse.Namespace) -> int:
    email = options.email.strip().lower()
    db = Database(settings.database_url)
    with db.sessions() as session:
        user = session.scalar(select(User).where(User.email == email))
        if user is not None:
            user.is_admin = True
            session.commit()
            print(f"{email} is an admin now")
            return 0
        password = getpass.getpass("Password: ")
        if (problem := password_problem(password, email)) is not None:
            print(problem, file=sys.stderr)
            return 1
        if getpass.getpass("Again: ") != password:
            print("The passwords differ", file=sys.stderr)
            return 1
        session.add(
            User(
                email=email,
                password_hash=hash_password(password),
                is_admin=True,
                email_verified_at=utcnow(),
                password_changed_at=utcnow(),
            )
        )
        session.commit()
    print(f"Admin {email} created. Two-factor login is set up at the first login.")
    return 0


def create_app_command(settings: Settings, options: argparse.Namespace) -> int:
    if not SLUG.fullmatch(options.slug):
        print("The slug may only have a-z, 0-9 and -, 2 to 50 characters", file=sys.stderr)
        return 1
    db = Database(settings.database_url)
    with db.sessions() as session:
        owner = session.scalar(select(User).where(User.email == options.owner.strip().lower()))
        if owner is None:
            print(f"No user {options.owner}", file=sys.stderr)
            return 1
        if session.scalar(select(App).where(App.slug == options.slug)):
            print(f"There is an app {options.slug} already", file=sys.stderr)
            return 1
        app = App(name=options.name, slug=options.slug, key=new_app_key(), frame_marker=options.marker)
        app.memberships.append(Membership(user=owner, role="owner"))
        session.add(app)
        session.commit()
        print(f"App {app.name} created. Crash reports go to {settings.public_url}/v1/apps/{app.key}/crash")
    return 0


def reset_2fa(settings: Settings, options: argparse.Namespace) -> int:
    db = Database(settings.database_url)
    with db.sessions() as session:
        user = session.scalar(select(User).where(User.email == options.email.strip().lower()))
        if user is None:
            print(f"No user {options.email}", file=sys.stderr)
            return 1
        reset_second_factors(session, user)
        session.add(AuditEntry(action="2FA reset", user_id=user.id, details="from the command line"))
        session.commit()
    print(f"2FA of {user.email} reset: they set it up again at their next login.")
    return 0


def reset_password(settings: Settings, options: argparse.Namespace) -> int:
    """Prints a link to set a new password: the way back in for an admin on a server without e-mail."""
    from crashdesk.web.auth import HANDED_RESET_TIME, new_reset_link

    db = Database(settings.database_url)
    with db.sessions() as session:
        user = session.scalar(select(User).where(User.email == options.email.strip().lower()))
        if user is None:
            print(f"No user {options.email}", file=sys.stderr)
            return 1
        session.add(AuditEntry(action="password reset link made", user_id=user.id, details="from the command line"))
        link = new_reset_link(session, settings.public_url, user, HANDED_RESET_TIME)
        print(f"Link to set a new password for {user.email} (works once, for 24 hours):\n{link}")
    return 0


def reset_second_factors(session, user: User) -> None:
    """For people who lost every factor: they must set up a new one at their next login. Logs them out."""
    user.totp_secret = user.totp_pending = user.totp_enabled_at = user.totp_last_step = None
    session.execute(delete(Passkey).where(Passkey.user_id == user.id))
    session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    session.execute(delete(WebSession).where(WebSession.user_id == user.id))


def send_test_mail(settings: Settings, options: argparse.Namespace) -> int:
    from crashdesk.security.mail import Mail, Mailer

    mailer = Mailer(settings)
    if not mailer.is_configured:
        print("SMTP is not set up: set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD and SMTP_FROM", file=sys.stderr)
        return 1
    error = mailer.deliver(Mail(to=options.to, subject="Crashdesk test mail", text="E-mail from Crashdesk works.\n"))
    print("Sent." if error is None else f"Could not send: {error}", file=sys.stdout if error is None else sys.stderr)
    return 0 if error is None else 1


def import_reports(settings: Settings, options: argparse.Namespace) -> int:
    """Reads the folders of SYNTRA's old crash server (<folder>/<version>-<problem>/<id>.json) into an app.
    Every report goes through the same checks as a new one; the arrival time is kept. Sends no alerts."""
    import json
    from datetime import UTC, datetime
    from pathlib import Path

    from crashdesk import crashes

    folder = Path(options.folder)
    if not folder.is_dir():
        print(f"{folder} is not a folder", file=sys.stderr)
        return 1
    db = Database(settings.database_url)
    imported = refused = 0
    with db.sessions() as session:
        app = session.scalar(select(App).where(App.slug == options.app))
        if app is None:
            print(f"No app {options.app}", file=sys.stderr)
            return 1
        for file in sorted(folder.glob("*/*.json")):
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
                received = datetime.fromtimestamp(int(data.pop("received")), UTC)
                report = crashes.check_report(json.dumps(data).encode(), app.frame_marker)
            except (OSError, ValueError, KeyError, TypeError, OverflowError, crashes.InvalidReport) as error:
                refused += 1
                print(f"Skipped {file}: {error}", file=sys.stderr)
                continue
            if crashes.store(session, app, report, received=received) is None:
                print("The app has too many problems; stopped.", file=sys.stderr)
                break
            imported += 1
    print(f"Imported {imported} reports into {options.app}, skipped {refused}.")
    return 0 if refused == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crashdesk", description="Crashdesk server")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="update the database, then run the server")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8000)
    commands.add_parser("migrate", help="update the database to this version")
    admin = commands.add_parser("create-admin", help="create an admin account, or make a user admin")
    admin.add_argument("email")
    app = commands.add_parser("create-app", help="create an app owned by a user")
    app.add_argument("--name", required=True)
    app.add_argument("--slug", required=True)
    app.add_argument("--marker", required=True, help="text every crash must have in a stack frame, e.g. SYNTRA")
    app.add_argument("--owner", required=True, help="e-mail of the owner")
    reset = commands.add_parser("reset-2fa", help="remove all second factors of a user who lost them")
    reset.add_argument("email")
    password = commands.add_parser("reset-password", help="print a link to set a new password (needs no e-mail)")
    password.add_argument("email")
    importer = commands.add_parser("import-reports", help="read the report folders of the old crash server")
    importer.add_argument("folder", help="the --folder of the old server, e.g. /reports")
    importer.add_argument("--app", required=True, help="slug of the app the reports belong to")
    commands.add_parser("maintenance", help="delete data past the retention now (the server does it hourly)")
    mail = commands.add_parser("send-test-mail", help="check the SMTP settings")
    mail.add_argument("to")
    options = parser.parse_args(argv)

    settings = Settings.from_env()
    if options.command == "serve":
        return serve(settings, options)
    if options.command == "migrate":
        migrate.upgrade(settings.database_url)
        return 0
    if options.command == "create-admin":
        return create_admin(settings, options)
    if options.command == "create-app":
        return create_app_command(settings, options)
    if options.command == "reset-2fa":
        return reset_2fa(settings, options)
    if options.command == "reset-password":
        return reset_password(settings, options)
    if options.command == "import-reports":
        return import_reports(settings, options)
    if options.command == "maintenance":
        from crashdesk import maintenance

        result = maintenance.run(Database(settings.database_url).engine)
        print("Another process is doing it right now." if result is None else f"Done: {result}")
        return 0
    if options.command == "send-test-mail":
        return send_test_mail(settings, options)
    return 2


if __name__ == "__main__":
    sys.exit(main())

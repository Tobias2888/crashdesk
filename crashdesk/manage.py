"""Command line: `crashdesk <command>`. In Docker: `docker compose exec crashdesk crashdesk <command>`."""

import argparse
import getpass
import re
import secrets
import sys

from sqlalchemy import select

from crashdesk import migrate
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.models import App, Membership, User
from crashdesk.passwords import hash_password, password_problem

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
        session.add(User(email=email, password_hash=hash_password(password), is_admin=True))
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
    return 2


if __name__ == "__main__":
    sys.exit(main())

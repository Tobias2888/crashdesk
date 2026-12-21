"""Tests run against a real PostgreSQL: TEST_DATABASE_URL if set (CI), otherwise a throwaway Docker container."""

import os
import secrets
import shutil
import subprocess
import time
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from crashdesk import migrate
from crashdesk.config import Settings
from crashdesk.db import Base, Database
from crashdesk.main import create_app
from crashdesk.manage import new_app_key
from crashdesk.models import App, Membership, User
from crashdesk.passwords import hash_password


def _start_container() -> tuple[str, str]:
    if shutil.which("docker") is None:
        pytest.exit("Set TEST_DATABASE_URL or install Docker to run the tests", returncode=2)
    name = f"crashdesk-test-{secrets.token_hex(4)}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=test", "-e", "POSTGRES_DB=test",
         "-p", "127.0.0.1::5432", "postgres:17-alpine"],
        check=True, capture_output=True,
    )  # fmt: skip
    port = subprocess.run(["docker", "port", name, "5432"], check=True, capture_output=True, text=True)
    url = f"postgresql+psycopg://postgres:test@127.0.0.1:{port.stdout.strip().rsplit(':', 1)[1]}/test"
    for _ in range(60):
        try:
            engine = create_engine(url)
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            engine.dispose()
            return name, url
        except Exception:
            time.sleep(0.5)
    subprocess.run(["docker", "stop", name], capture_output=True)
    pytest.exit("PostgreSQL in Docker did not start", returncode=2)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    url = os.environ.get("TEST_DATABASE_URL")
    container = None
    if not url:
        container, url = _start_container()
    try:
        migrate.upgrade(url)
        yield url
    finally:
        if container:
            subprocess.run(["docker", "stop", container], capture_output=True)


@pytest.fixture
def settings(database_url: str) -> Settings:
    return Settings(database_url=database_url, secret_key="t" * 32, public_url="http://testserver")


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    database = Database(settings.database_url)
    yield database
    with database.engine.begin() as connection:
        tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
        connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    database.dispose()


@pytest.fixture
def client(settings: Settings, db: Database) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture
def app_row(db: Database) -> App:
    with db.sessions() as session:
        owner = User(email="owner@example.org", password_hash=hash_password("a good password"))
        app = App(name="SYNTRA", slug="syntra", key=new_app_key(), frame_marker="SYNTRA")
        app.memberships.append(Membership(user=owner, role="owner"))
        session.add(app)
        session.commit()
        return app

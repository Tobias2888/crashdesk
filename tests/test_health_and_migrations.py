from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text

from crashdesk import migrate
from crashdesk.config import Settings
from crashdesk.main import create_app


def test_health(client: TestClient) -> None:
    assert client.get("/health/live").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/health/ready").status_code == 200


def test_not_ready_without_database() -> None:
    settings = Settings(database_url="postgresql+psycopg://nobody:x@127.0.0.1:1/none", secret_key="t" * 32)
    with TestClient(create_app(settings)) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503


def test_migrations_go_down_and_up_again(database_url: str) -> None:
    # On a database of its own, so that the other tests keep their tables
    admin = create_engine(database_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text("DROP DATABASE IF EXISTS crashdesk_migrations"))
        connection.execute(text("CREATE DATABASE crashdesk_migrations"))
    url = database_url.rsplit("/", 1)[0] + "/crashdesk_migrations"
    try:
        migrate.upgrade(url)
        fresh = create_engine(url)
        assert migrate.is_current(fresh)
        assert "crash_reports" in inspect(fresh).get_table_names()
        migrate.downgrade(url, "base")
        assert not migrate.is_current(fresh)
        assert "crash_reports" not in inspect(fresh).get_table_names()
        migrate.upgrade(url)
        assert migrate.is_current(fresh)
        fresh.dispose()
    finally:
        with admin.connect() as connection:
            connection.execute(text("DROP DATABASE IF EXISTS crashdesk_migrations WITH (FORCE)"))
        admin.dispose()

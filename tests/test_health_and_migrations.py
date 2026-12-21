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


def test_problems_from_before_get_their_top_frame(database_url: str) -> None:
    admin = create_engine(database_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text("DROP DATABASE IF EXISTS crashdesk_backfill"))
        connection.execute(text("CREATE DATABASE crashdesk_backfill"))
    url = database_url.rsplit("/", 1)[0] + "/crashdesk_backfill"
    try:
        migrate.upgrade(url, "0002")
        engine = create_engine(url)
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO apps (id, name, slug, key, frame_marker, retention_days, created_at) "
                "VALUES (1, 'S', 's', 'k', 'SYNTRA', 90, now());"
                "INSERT INTO problems (id, app_id, version, fingerprint, reason, message, count, first_seen, "
                "last_seen) VALUES (1, 1, '0.1.0', 'f', 'SIGSEGV', '', 1, now(), now());"
                "INSERT INTO crash_reports (app_id, problem_id, report_id, version, system, seconds, reason, message, "
                "stack, received_at) VALUES (1, 1, gen_random_uuid(), '0.1.0', 'Linux', 1, 'SIGSEGV', '', "
                "'[\"libc(+0x1)\", \"syntra(+0x2)\"]', now())"
            ))  # fmt: skip
        migrate.upgrade(url)
        with engine.connect() as connection:
            assert connection.execute(text("SELECT top_frame FROM problems")).scalar() == "syntra(+0x2)"
        engine.dispose()
    finally:
        with admin.connect() as connection:
            connection.execute(text("DROP DATABASE IF EXISTS crashdesk_backfill WITH (FORCE)"))
        admin.dispose()


def test_unconfirmed_accounts_from_before_still_need_confirming(database_url: str) -> None:
    admin = create_engine(database_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text("DROP DATABASE IF EXISTS crashdesk_confirm"))
        connection.execute(text("CREATE DATABASE crashdesk_confirm"))
    url = database_url.rsplit("/", 1)[0] + "/crashdesk_confirm"
    try:
        migrate.upgrade(url, "0005")
        engine = create_engine(url)
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO users (email, password_hash, is_admin, is_locked, created_at, email_verified_at) VALUES "
                "('done@example.org', 'x', false, false, now(), now()), "
                "('open@example.org', 'x', false, false, now(), NULL)"
            ))  # fmt: skip
        migrate.upgrade(url)
        with engine.connect() as connection:
            rows = dict(connection.execute(text("SELECT email, must_confirm_email FROM users")).all())
        assert rows == {"done@example.org": False, "open@example.org": True}
        engine.dispose()
    finally:
        with admin.connect() as connection:
            connection.execute(text("DROP DATABASE IF EXISTS crashdesk_confirm WITH (FORCE)"))
        admin.dispose()

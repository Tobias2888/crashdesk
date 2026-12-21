from alembic import context
from sqlalchemy import create_engine

from crashdesk import models  # noqa: F401  (registers the tables)
from crashdesk.db import Base

url = context.config.attributes.get("database_url") or context.config.get_main_option("sqlalchemy.url")
connection = context.config.attributes.get("connection")


def include_object(item, name, kind, reflected, compare_to) -> bool:
    """Partitions of log_entries (log_entries_p20261221 ...) are made at run time, not by migrations."""
    if kind == "table" and name.startswith("log_entries_p"):
        return False
    # GIN indexes on log_entries, made by hand in 0004 (expressions Alembic cannot compare)
    return not (kind == "index" and name in {"ix_log_entries_message", "ix_log_entries_fields"})


def run(connection) -> None:
    context.configure(
        connection=connection, target_metadata=Base.metadata, compare_type=True, include_object=include_object
    )
    with context.begin_transaction():
        context.run_migrations()


if connection is not None:
    run(connection)
else:
    engine = create_engine(url)
    with engine.connect() as new_connection:
        run(new_connection)
    engine.dispose()

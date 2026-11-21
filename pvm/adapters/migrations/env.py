"""Configure Alembic for the workspace adapter's SQLAlchemy transaction."""

from alembic import context

from pvm.adapters.sqlite_schema import metadata

connection = context.config.attributes["connection"]
context.configure(
    connection=connection,
    target_metadata=metadata,
    transactional_ddl=True,
    render_as_batch=True,
)

with context.begin_transaction():
    context.run_migrations()

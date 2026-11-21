"""Create the initial workspace database."""

from alembic import op

from pvm.adapters.sqlite_schema import metadata

revision = "0001_workspace"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    metadata.create_all(bind=op.get_bind(), checkfirst=False)


def downgrade() -> None:
    raise NotImplementedError("Restore a validated snapshot instead of downgrading in place")

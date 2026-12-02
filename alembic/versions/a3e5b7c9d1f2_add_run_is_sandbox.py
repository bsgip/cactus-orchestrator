"""Adds run.is_sandbox - flags runs that were created from a user supplied (sandbox) test definition.

Revision ID: a3e5b7c9d1f2
Revises: 7d3f1c9a4e21
Create Date: 2026-12-02 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a3e5b7c9d1f2"
down_revision: str | None = "7d3f1c9a4e21"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("run", sa.Column("is_sandbox", sa.BOOLEAN(), server_default=sa.false(), nullable=False))


def downgrade() -> None:
    op.drop_column("run", "is_sandbox")

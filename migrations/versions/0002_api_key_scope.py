"""API key scope

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

key_scope = sa.Enum("submit", "admin", name="key_scope")


def upgrade() -> None:
    key_scope.create(op.get_bind(), checkfirst=True)
    op.add_column("api_keys", sa.Column("scope", key_scope, nullable=False, server_default="submit"))


def downgrade() -> None:
    op.drop_column("api_keys", "scope")
    key_scope.drop(op.get_bind(), checkfirst=True)

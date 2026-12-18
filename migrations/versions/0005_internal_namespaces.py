"""In-house namespaces

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "internal_namespaces",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("purl_type", sa.String(length=50), nullable=False),
        sa.Column("prefix", sa.String(length=500), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("purl_type", "prefix"),
    )


def downgrade() -> None:
    op.drop_table("internal_namespaces")

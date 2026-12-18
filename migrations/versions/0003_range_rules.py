"""Version range rules

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "range_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("package_id", sa.Integer(), nullable=False),
        sa.Column("spec", sa.String(length=500), nullable=False),
        sa.Column("status", postgresql.ENUM("allowed", "blocked", name="status", create_type=False), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["package_id"], ["packages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("package_id", "spec", "status"),
    )
    op.create_index(op.f("ix_range_rules_package_id"), "range_rules", ["package_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_range_rules_package_id"), table_name="range_rules")
    op.drop_table("range_rules")

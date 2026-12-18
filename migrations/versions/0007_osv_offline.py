"""Offline OSV database

Revision ID: 0007
Revises: 0006
"""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "osv_affected",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=100), nullable=False),
        sa.Column("ecosystem", sa.String(length=100), nullable=False),
        sa.Column("name", sa.String(length=500), nullable=False),
        sa.Column("versions", sa.JSON(), nullable=False),
        sa.Column("ranges", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_osv_affected_package", "osv_affected", ["ecosystem", "name"], unique=False)
    op.create_index(op.f("ix_osv_affected_vulnerability_id"), "osv_affected", ["vulnerability_id"], unique=False)
    op.create_table(
        "osv_imports",
        sa.Column("ecosystem", sa.String(length=100), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("records", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=1000), nullable=False),
        sa.PrimaryKeyConstraint("ecosystem"),
    )


def downgrade() -> None:
    op.drop_table("osv_imports")
    op.drop_index(op.f("ix_osv_affected_vulnerability_id"), table_name="osv_affected")
    op.drop_index("ix_osv_affected_package", table_name="osv_affected")
    op.drop_table("osv_affected")

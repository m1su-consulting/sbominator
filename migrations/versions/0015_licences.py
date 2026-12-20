"""Licences (ADR 0011): per version and in the history, and the licence rules

Revision ID: 0015
Revises: 0014
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("package_versions", sa.Column("license", sa.String(length=1000), nullable=False, server_default=""))
    op.add_column("package_versions", sa.Column("license_ids", postgresql.ARRAY(sa.String(length=200)),
                                                nullable=False, server_default="{}"))
    op.create_index("ix_package_versions_license_ids", "package_versions", ["license_ids"], postgresql_using="gin")
    op.add_column("submission_dependencies", sa.Column("license", sa.String(length=1000), nullable=False,
                                                       server_default=""))
    op.create_table(
        "license_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("license", sa.String(length=200), nullable=False),
        sa.Column("project_prefix", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("approved", sa.Boolean(), nullable=False),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("license", "project_prefix"),
    )


def downgrade() -> None:
    op.drop_table("license_rules")
    op.drop_column("submission_dependencies", "license")
    op.drop_index("ix_package_versions_license_ids", table_name="package_versions")
    op.drop_column("package_versions", "license_ids")
    op.drop_column("package_versions", "license")

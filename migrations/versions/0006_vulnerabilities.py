"""Vulnerabilities from OSV.dev

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String(length=100), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("aliases", sa.JSON(), nullable=False),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "version_vulnerabilities",
        sa.Column("version_id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=100), nullable=False),
        sa.ForeignKeyConstraint(["version_id"], ["package_versions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("version_id", "vulnerability_id"),
    )
    op.create_index(op.f("ix_version_vulnerabilities_vulnerability_id"), "version_vulnerabilities",
                    ["vulnerability_id"], unique=False)
    op.add_column("package_versions", sa.Column("vulns_checked_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("package_versions", "vulns_checked_at")
    op.drop_index(op.f("ix_version_vulnerabilities_vulnerability_id"), table_name="version_vulnerabilities")
    op.drop_table("version_vulnerabilities")
    op.drop_table("vulnerabilities")

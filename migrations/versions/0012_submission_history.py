"""History: where each SBOM came from, and the result per dependency at the time

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op


revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sbom_submissions", sa.Column("ref", sa.String(length=255), nullable=False, server_default=""))
    op.add_column("sbom_submissions", sa.Column("commit_sha", sa.String(length=64), nullable=False, server_default=""))
    op.add_column("sbom_submissions", sa.Column("pipeline_url", sa.String(length=1000), nullable=False,
                                                server_default=""))
    op.create_table(
        "submission_dependencies",
        sa.Column("submission_id", sa.Integer(), nullable=False),
        sa.Column("purl", sa.String(length=2000), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("new", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("vulnerabilities", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["submission_id"], ["sbom_submissions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("submission_id", "purl"),
    )
    op.create_index("ix_submission_dependencies_purl", "submission_dependencies", ["purl"])


def downgrade() -> None:
    op.drop_index("ix_submission_dependencies_purl", table_name="submission_dependencies")
    op.drop_table("submission_dependencies")
    op.drop_column("sbom_submissions", "pipeline_url")
    op.drop_column("sbom_submissions", "commit_sha")
    op.drop_column("sbom_submissions", "ref")

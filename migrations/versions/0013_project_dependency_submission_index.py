"""Index project_dependencies.last_submission_id

Every registered SBOM, and the project pages, look up the rows of one submission; without the index that
was a full scan of the table, which grows with every project.

Revision ID: 0013
Revises: 0012
"""
from alembic import op


revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_project_dependencies_last_submission_id", "project_dependencies", ["last_submission_id"])


def downgrade() -> None:
    op.drop_index("ix_project_dependencies_last_submission_id", table_name="project_dependencies")

"""API key scope; add the projects.last_submission_id foreign key that 0001 left out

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
    # 0001 declared this constraint with use_alter=True inside create_table, which skips it.
    op.create_foreign_key("fk_projects_last_submission", "projects", "sbom_submissions",
                          ["last_submission_id"], ["id"])


def downgrade() -> None:
    op.drop_constraint("fk_projects_last_submission", "projects", type_="foreignkey")
    op.drop_column("api_keys", "scope")
    key_scope.drop(op.get_bind(), checkfirst=True)

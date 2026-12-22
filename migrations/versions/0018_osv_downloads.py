"""What osv-sync last saw at each ecosystem's download address, so it imports only when the file changed

Revision ID: 0018
Revises: 0017
"""
import sqlalchemy as sa
from alembic import op


revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "osv_downloads",
        sa.Column("ecosystem", sa.String(length=100), nullable=False),
        sa.Column("url", sa.String(length=1000), nullable=False, server_default=""),
        sa.Column("etag", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("last_modified", sa.String(length=100), nullable=False, server_default=""),
        sa.Column("sha256", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.Text(), nullable=False, server_default=""),
        sa.PrimaryKeyConstraint("ecosystem"),
    )


def downgrade() -> None:
    op.drop_table("osv_downloads")

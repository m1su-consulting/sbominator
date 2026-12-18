"""Single sign-on users, administrators and group links

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("oidc_issuer", sa.String(length=500), nullable=True))
    op.add_column("users", sa.Column("oidc_subject", sa.String(length=255), nullable=True))
    op.add_column("users", sa.Column("email", sa.String(length=320), server_default="", nullable=False))
    op.add_column("users", sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("is_admin", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.add_column("users", sa.Column("sync_blocked", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.add_column("users", sa.Column("synced_at", sa.DateTime(timezone=True), nullable=True))
    op.create_unique_constraint("users_oidc_issuer_oidc_subject_key", "users", ["oidc_issuer", "oidc_subject"])
    # Owners ran the admin page until now: keep it that way so nobody is locked out by the upgrade.
    op.execute("UPDATE users SET is_admin = true WHERE role = 'owner'")
    op.create_table(
        "group_links",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("group_name", sa.String(length=500), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("created_by_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("group_name"),
    )


def downgrade() -> None:
    op.drop_table("group_links")
    op.drop_constraint("users_oidc_issuer_oidc_subject_key", "users", type_="unique")
    for col in ("synced_at", "sync_blocked", "is_admin", "last_login_at", "email", "oidc_subject", "oidc_issuer"):
        op.drop_column("users", col)

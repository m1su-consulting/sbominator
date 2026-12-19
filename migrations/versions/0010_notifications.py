"""Notifications to owners: events and delivery rules

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op


revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("notification_events",
    sa.Column("id", sa.BigInteger(), nullable=False),
    sa.Column("kind", sa.String(length=40), nullable=False),
    sa.Column("project_path", sa.String(length=500), nullable=False),
    sa.Column("severity", sa.String(length=20), nullable=False),
    sa.Column("payload", sa.JSON(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    sa.PrimaryKeyConstraint("id")
    )
    op.create_index(op.f("ix_notification_events_created_at"), "notification_events", ["created_at"], unique=False)
    op.create_table("notification_rules",
    sa.Column("id", sa.Integer(), nullable=False),
    sa.Column("name", sa.String(length=200), nullable=False),
    sa.Column("channel", sa.String(length=20), nullable=False),
    sa.Column("target", sa.Text(), nullable=False),
    sa.Column("secret", sa.String(length=200), nullable=False),
    sa.Column("kinds", sa.JSON(), nullable=False),
    sa.Column("project_prefix", sa.String(length=500), nullable=False),
    sa.Column("min_severity", sa.String(length=20), nullable=False),
    sa.Column("digest_minutes", sa.Integer(), nullable=False),
    sa.Column("enabled", sa.Boolean(), nullable=False),
    sa.Column("user_id", sa.Integer(), nullable=True),
    sa.Column("created_by_id", sa.Integer(), nullable=True),
    sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    sa.Column("cursor", sa.BigInteger(), nullable=False),
    sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("failures", sa.Integer(), nullable=False),
    sa.Column("last_error", sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
    sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
    sa.PrimaryKeyConstraint("id"),
    sa.UniqueConstraint("user_id")
    )


def downgrade() -> None:
    op.drop_table("notification_rules")
    op.drop_index(op.f("ix_notification_events_created_at"), table_name="notification_events")
    op.drop_table("notification_events")

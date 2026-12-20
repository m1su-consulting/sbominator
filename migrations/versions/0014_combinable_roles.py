"""Four roles that combine (ADR 0013): admin, security, license, read

owner becomes security, reporter becomes read, and the administrator flag becomes the admin role. Group links
are renamed the same way. Everyone keeps exactly the rights they had (FR-35).

Revision ID: 0014
Revises: 0013
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("roles", postgresql.ARRAY(sa.String(length=20)), nullable=False,
                                     server_default="{}"))
    op.execute("""
        UPDATE users SET roles =
            (CASE WHEN is_admin THEN ARRAY['admin'] ELSE ARRAY[]::varchar[] END)
            || (CASE WHEN role = 'owner' THEN ARRAY['security'] ELSE ARRAY['read'] END)::varchar[]
    """)
    op.drop_column("users", "is_admin")
    op.drop_column("users", "role")
    op.execute("DROP TYPE role")
    op.execute("UPDATE group_links SET role = 'security' WHERE role = 'owner'")
    op.execute("UPDATE group_links SET role = 'read' WHERE role = 'reporter'")


def downgrade() -> None:
    # license has no older equivalent: it becomes reporter (it could only look before 1.0)
    op.execute("UPDATE group_links SET role = 'owner' WHERE role = 'security'")
    op.execute("UPDATE group_links SET role = 'reporter' WHERE role IN ('read', 'license')")
    role = postgresql.ENUM("owner", "reporter", name="role")
    role.create(op.get_bind())
    op.add_column("users", sa.Column("role", role, nullable=False, server_default="reporter"))
    op.add_column("users", sa.Column("is_admin", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("""
        UPDATE users SET role = CASE WHEN 'security' = ANY(roles) THEN 'owner'::role ELSE 'reporter'::role END,
                         is_admin = 'admin' = ANY(roles)
    """)
    op.alter_column("users", "role", server_default=None)
    op.drop_column("users", "roles")

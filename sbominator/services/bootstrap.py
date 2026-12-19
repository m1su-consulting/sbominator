"""First start: create the root account, the way in before any SSO group is linked."""

import logging
import secrets

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.models import AuditEvent, Role, User
from sbominator.security import MIN_PASSWORD_LENGTH, hash_password

ROOT = "root"
log = logging.getLogger("sbominator")


def is_root(user: User) -> bool:
    return user.username == ROOT and not user.is_sso


def ensure_root(session: Session) -> str | None:
    """Create root if the database has no users at all. Returns the password if one was generated."""
    if session.scalars(select(User.id).limit(1)).first() is not None:
        return None
    given = get_settings().initial_root_password
    if given and len(given) < MIN_PASSWORD_LENGTH:
        raise RuntimeError(f"SBOMINATOR_INITIAL_ROOT_PASSWORD must be at least {MIN_PASSWORD_LENGTH} characters")
    password = given or secrets.token_urlsafe(18)
    user = User(username=ROOT, display_name="Administrator", password_hash=hash_password(password),
                role=Role.owner, is_admin=True)
    session.add(user)
    try:
        session.flush()
    except IntegrityError:  # another process got there first
        session.rollback()
        return None
    session.add(AuditEvent(actor_user_id=None, action="user_created", target_type="user", target_id=user.id,
                           details={"username": ROOT, "role": "owner", "admin": True, "via": "first start"}))
    session.commit()
    if given:
        log.warning("Created the root account with SBOMINATOR_INITIAL_ROOT_PASSWORD")
        return None
    return password

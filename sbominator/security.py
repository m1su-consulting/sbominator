import hashlib
import hmac
import secrets
from datetime import datetime, timezone

import bcrypt
from sqlalchemy import select
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.models import ApiKey, AuditEvent, KeyScope, User

API_KEY_PREFIX = "sbom_"
MIN_PASSWORD_LENGTH = 12
MIN_LENGTH = MIN_PASSWORD_LENGTH
_DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt()).decode()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_api_key(
    session: Session, name: str, created_by: User | None, scope: KeyScope = KeyScope.submit
) -> tuple[ApiKey, str]:
    """Returns the stored row and the plaintext key (shown once)."""
    plain = API_KEY_PREFIX + secrets.token_urlsafe(32)
    row = ApiKey(name=name, prefix=plain[: len(API_KEY_PREFIX) + 6], key_hash=_hash_key(plain), scope=scope,
                 created_by_id=created_by.id if created_by else None)
    session.add(row)
    session.flush()
    session.add(AuditEvent(actor_user_id=created_by.id if created_by else None, action="api_key_created",
                           target_type="api_key", target_id=row.id, details={"name": name, "scope": scope.value}))
    session.commit()
    return row, plain


def lookup_api_key(session: Session, plain: str) -> ApiKey | None:
    row = session.scalars(select(ApiKey).where(ApiKey.key_hash == _hash_key(plain))).first()
    if row is None or row.revoked_at is not None:
        session.rollback()  # end the transaction so the connection goes back to the pool
        return None
    now = datetime.now(timezone.utc)
    touch = get_settings().api_key_touch_seconds
    if row.last_used_at is None or (now - row.last_used_at).total_seconds() >= touch:
        row.last_used_at = now
    session.commit()
    return row


def authenticate_user(session: Session, username: str, password: str) -> User | None:
    user = session.scalars(select(User).where(User.username == username)).first()
    if user is None:
        verify_password(password, _DUMMY_HASH)  # same cost as a real check, so usernames can't be probed by timing
        return None
    if user.is_active and verify_password(password, user.password_hash):
        return user
    return None


def session_tag(user: User) -> str:
    """A tag of the user's password hash, kept in the session cookie: changing the password ends other sessions."""
    key = get_settings().secret_key.encode()
    return hmac.new(key, (user.password_hash or "").encode(), hashlib.sha256).hexdigest()[:24]


def start_session(request_session: dict, user: User) -> None:
    request_session.clear()
    request_session["uid"] = user.id
    request_session["pw"] = session_tag(user)

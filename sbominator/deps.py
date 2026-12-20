"""FastAPI dependencies for auth."""

from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.db import get_session
from sbominator.models import ApiKey, KeyScope, Role, User
import secrets

from sbominator.security import lookup_api_key, session_tag

DB = Annotated[Session, Depends(get_session)]


class LoginRequired(Exception):
    """Raised by UI dependencies; turned into a redirect to /login."""


def current_user_optional(request: Request, session: DB) -> User | None:
    uid = request.session.get("uid")
    if uid is None:
        return None
    user = session.get(User, uid)
    if (user is None or not user.is_active or user.sync_blocked
            or not secrets.compare_digest(str(request.session.get("pw", "")), session_tag(user))):
        request.session.clear()
        return None
    return user


def current_user(user: Annotated[User | None, Depends(current_user_optional)]) -> User:
    if user is None:
        raise LoginRequired()
    return user


def require(role: Role):
    """A dependency that lets only signed-in users with this role through (ADR 0013); others get 403.

    The one place permissions are checked: use it, e.g. through the Security, License and Admin types in
    sbominator.web.common, rather than looking at user.roles in a route."""

    def check(user: Annotated[User, Depends(current_user)]) -> User:
        if not user.has(role):
            raise HTTPException(403, f"The {role.value} role is required")
        return user

    check.__name__ = f"require_{role.value}"
    return check


def optional_api_client(
    session: DB,
    user: Annotated[User | None, Depends(current_user_optional)],
    authorization: Annotated[str | None, Header()] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> ApiKey | User | None:
    """The caller's key or browser session, or None when there is neither. A wrong key is always refused."""
    key = x_api_key
    if not key and authorization and authorization.lower().startswith("bearer "):
        key = authorization[7:].strip()
    if key:
        row = lookup_api_key(session, key)
        if row is None:
            raise HTTPException(401, "Invalid or revoked API key")
        return row
    return user


_KEY_REQUIRED = "API key required (Authorization: Bearer <key> or X-API-Key)"


def api_client(client: Annotated[ApiKey | User | None, Depends(optional_api_client)]) -> ApiKey | User:
    if client is None:
        raise HTTPException(401, _KEY_REQUIRED)
    return client


_anonymous_checks = None


def check_client(
    request: Request,
    client: Annotated[ApiKey | User | None, Depends(optional_api_client)],
) -> ApiKey | User | None:
    """/check: a key or a browser session as usual, or nobody at all unless SBOMINATOR_CHECK_REQUIRES_KEY.
    A wrong key is still refused; callers without one are rate limited per IP address."""
    global _anonymous_checks
    if client is not None:
        return client
    settings = get_settings()
    if settings.check_requires_key:
        raise HTTPException(401, _KEY_REQUIRED)
    from sbominator.throttle import RateLimit

    if _anonymous_checks is None or _anonymous_checks.limit != settings.anonymous_check_per_minute:
        _anonymous_checks = RateLimit("check", settings.anonymous_check_per_minute)
    if not _anonymous_checks.allow(request.client.host if request.client else "?"):
        raise HTTPException(429, "Too many checks without an API key; try again in a minute or use a key",
                            headers={"Retry-After": "60"})
    return None


def admin_api_key(client: Annotated[ApiKey | User, Depends(api_client)]) -> ApiKey:
    """Writes through the API need an admin-scoped key (browser sessions use the UI, which has CSRF protection)."""
    if not isinstance(client, ApiKey) or client.scope != KeyScope.admin:
        raise HTTPException(403, "An API key with admin scope is required")
    return client


def api_key(client: Annotated[ApiKey | User, Depends(api_client)]) -> ApiKey:
    """Calls that store something need an API key; a browser session may only read."""
    if not isinstance(client, ApiKey):
        raise HTTPException(403, "Submitting an SBOM needs an API key (Authorization: Bearer <key> or X-API-Key)")
    return client

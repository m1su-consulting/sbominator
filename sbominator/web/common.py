"""Shared by the web UI modules: templates, rendering, CSRF and the role-checked user types."""

import hashlib
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import unquote, urlencode

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from sbominator import __version__
from sbominator.config import get_settings
from sbominator.deps import current_user, require
from sbominator.models import (
    AuditEvent,
    Role,
    User,
)
from sbominator.services import licenses
from sbominator.throttle import LoginThrottle


templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
PAGE_SIZE = 50
_settings = get_settings()
login_throttle = LoginThrottle(_settings.login_max_failures, _settings.login_window_seconds)

CurrentUser = Annotated[User, Depends(current_user)]
Security = Annotated[User, Depends(require(Role.security))]  # allow and block dependencies
License = Annotated[User, Depends(require(Role.license))]  # approve licences
Admin = Annotated[User, Depends(require(Role.admin))]  # users, group links, keys, settings


def _ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    s = int((datetime.now(timezone.utc) - dt).total_seconds())
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{s // n}{unit} ago"
    return "just now"


templates.env.filters["ago"] = _ago
templates.env.globals["version"] = __version__


def _static_hash() -> str:
    """A short hash of the static files, so a browser fetches them again whenever they change, also between builds
    of one version (edge, release candidates) where ?v=<version> would stay the same."""
    h = hashlib.sha256()
    for f in sorted((Path(__file__).parent / "static").rglob("*")):
        if f.is_file():
            h.update(f.name.encode() + f.read_bytes())
    return h.hexdigest()[:12]


templates.env.globals["static_hash"] = _static_hash()
templates.env.globals["Role"] = Role
templates.env.globals["role_help"] = {
    "admin": "users, group links, keys, settings",
    "security": "allow and block dependencies",
    "license": "approve licences",
    "read": "look, change nothing",
}
templates.env.filters["purl"] = lambda k: unquote(k or "")
templates.env.filters["purl_type"] = lambda p: (p or "").removeprefix("pkg:").split("/", 1)[0]
templates.env.filters["purl_name"] = lambda p: unquote((p or "").removeprefix("pkg:").split("/", 1)[-1])
templates.env.filters["dt"] = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else ""
templates.env.filters["licence_parts"] = licenses.parts


def _csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = request.session["csrf"] = secrets.token_urlsafe(24)
    return tok


def check_csrf(request: Request, csrf: Annotated[str, Form()] = "") -> None:
    if not csrf or not secrets.compare_digest(csrf, request.session.get("csrf", "")):
        raise HTTPException(400, "Invalid form token, reload the page and try again")


CSRF = Depends(check_csrf)


def render(request: Request, name: str, user: User | None, **ctx) -> HTMLResponse:
    flash = request.session.pop("flash", None)
    return templates.TemplateResponse(
        request, name, {"user": user, "csrf": _csrf(request), "flash": flash, "Role": Role, **ctx}
    )


def _safe_next(next: str | None, default: str = "/") -> str:
    """Only paths on this site: not //host, and not /\\host, which browsers also read as another host."""
    if not next or not next.startswith("/") or next.startswith("//") or "\\" in next or not next.isprintable():
        return default
    # rebuilt behind a fixed "/" so the result can only ever be a path here (and code scanning can see that)
    return "/" + next[1:]


def back(request: Request, url: str, msg: str | None = None, default: str = "/") -> RedirectResponse:
    """Redirect to a path on this site (anything else goes to `default`) and show `msg` there."""
    if msg:
        request.session["flash"] = msg
    return RedirectResponse(_safe_next(url, default), status_code=303)


REASON_MAX = 2000
NO_REASON = "Give a reason (at most 2,000 characters): every block, allow, exception and rule change needs one"


def reason_of(note: str) -> str | None:
    """The reason a person gave for a decision, or None when it is missing or too long (FR: every decision has one)."""
    n = (note or "").strip()
    return n if n and len(n) <= REASON_MAX else None


def _audit(session: Session, user: User, action: str, ttype: str, tid: int, **details) -> None:
    session.add(AuditEvent(actor_user_id=user.id, action=action, target_type=ttype, target_id=tid, details=details))


def _qs(params: dict, **override) -> str:
    merged = {k: v for k, v in {**params, **override}.items() if v not in (None, "", False)}
    return "?" + urlencode(merged) if merged else ""

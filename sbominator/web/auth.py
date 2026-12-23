"""Sign-in (password and single sign-on), the account page and sign-out."""

from datetime import datetime, timezone
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select

from sbominator.config import get_settings
from sbominator.deps import DB, current_user_optional
from sbominator.models import (
    NotificationRule,
    User,
)
from sbominator.security import (
    MIN_PASSWORD_LENGTH,
    authenticate_user,
    hash_password,
    start_session,
    verify_password,
)
from sbominator.web.common import _safe_next, CSRF, CurrentUser, _audit, back, login_throttle, render
from sbominator.web.admin import _rule_form

router = APIRouter(include_in_schema=False)


# ------------------------------------------------------------------ auth
def _login_page(request: Request, next: str, error: str | None, status: int = 200, *, local: bool = False,
                notice: str | None = None) -> HTMLResponse:
    """local: the page at /login/local, which always shows the username/password form (root's way in when
    sign-in goes straight to SSO)."""
    s = get_settings()
    resp = render(request, "login.html", None, next=next, error=error, notice=notice, oidc=s.oidc_enabled,
                  oidc_label=s.oidc_button_label, local_login=s.local_login,
                  root_only=not s.local_login and s.root_login,
                  show_root=local or request.query_params.get("root") == "1"
                  or (error is not None and not s.local_login))
    resp.status_code = status
    return resp


@router.get("/login")
def login_form(request: Request, user: Annotated[User | None, Depends(current_user_optional)], next: str = "/",
               signed_out: bool = False):
    if user:
        return RedirectResponse("/", status_code=303)
    if signed_out:  # not straight back to SSO, which would sign the person in again at once
        return _login_page(request, next, None, notice="You are signed out.")
    s = get_settings()
    if s.sso_auto_redirect and s.oidc_enabled:
        return RedirectResponse(f"/login/oidc?{urlencode({'next': _safe_next(next)})}", status_code=303)
    return _login_page(request, next, None)


@router.get("/login/local")
def login_local_form(request: Request, user: Annotated[User | None, Depends(current_user_optional)],
                     next: str = "/"):
    """Username and password, also when sign-in goes straight to SSO: root's way in when SSO is down."""
    if user:
        return RedirectResponse("/", status_code=303)
    s = get_settings()
    if not s.local_login and not s.root_login:
        raise HTTPException(404)
    return _login_page(request, next, None, local=True)


@router.get("/login/oidc")
def oidc_start(request: Request, next: str = "/"):
    from sbominator.services import oidc

    s = get_settings()
    if not s.oidc_enabled:
        raise HTTPException(404)
    redirect_uri = s.oidc_redirect_uri or str(request.url_for("oidc_callback"))
    try:
        url, pending = oidc.start(redirect_uri)
    except oidc.OidcError as e:
        return _login_page(request, next, str(e), 502)
    request.session["oidc"] = {**pending, "next": _safe_next(next)}
    return RedirectResponse(url, status_code=303)


@router.get("/login/oidc/callback", name="oidc_callback")
def oidc_callback(request: Request, session: DB, code: str = "", state: str = "", error: str = "",
                  error_description: str = ""):
    from sbominator.services import oidc

    if not get_settings().oidc_enabled:
        raise HTTPException(404)
    pending = request.session.pop("oidc", None)
    next = (pending or {}).get("next", "/")
    if error:
        return _login_page(request, next, f"Sign-in was cancelled or refused: {error_description or error}"[:300], 400)
    try:
        claims, id_token = oidc.finish(pending, state, code)
        user = oidc.login(session, oidc.identity(claims))
    except oidc.OidcError as e:
        session.rollback()
        return _login_page(request, next, str(e), 403)
    start_session(request.session, user)
    request.session["sso"] = True
    if len(id_token) <= 2500:  # the session is a cookie; a big token (many groups) would not fit
        request.session["idt"] = id_token
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/login")
def login(
    request: Request, session: DB,
    username: Annotated[str, Form()], password: Annotated[str, Form()], next: Annotated[str, Form()] = "/",
):
    from sbominator.services.bootstrap import ROOT

    s = get_settings()
    username = username.strip()
    if not s.local_login and not (s.root_login and username == ROOT):
        return _login_page(request, next, "Sign in with SSO.", 403)
    keys = (f"user:{username.lower()}", f"ip:{request.client.host if request.client else '?'}")
    if login_throttle.blocked(*keys):
        return _login_page(request, next, "Too many failed attempts. Wait a while and try again.", 429)
    user = authenticate_user(session, username, password)
    if user is None:
        login_throttle.fail(*keys)
        return _login_page(request, next, "Wrong username or password")
    login_throttle.reset(keys[0])
    user.last_login_at = datetime.now(timezone.utc)
    session.commit()
    start_session(request.session, user)
    return RedirectResponse(_safe_next(next), status_code=303)


@router.get("/account")
def account(request: Request, session: DB, user: CurrentUser):
    from sbominator.services import notify
    from sbominator.services.osv import SEVERITIES

    mine = session.scalars(select(NotificationRule).where(NotificationRule.user_id == user.id)).first()
    return render(request, "account.html", user, mine=mine, kinds={k: notify.KINDS[k] for k in notify.personal_kinds(user)},
                  digests=notify.DIGESTS, severities=SEVERITIES[1:], settings=get_settings())


@router.post("/account/notifications", dependencies=[CSRF])
def account_notifications(
    request: Request, session: DB, user: CurrentUser,
    kinds: Annotated[list[str], Form()] = [],  # noqa: B006 - FastAPI copies form defaults
    project_prefix: Annotated[str, Form()] = "", min_severity: Annotated[str, Form()] = "",
    digest_minutes: Annotated[str, Form()] = "0", email: Annotated[str, Form()] = "", enabled: Annotated[str, Form()] = "",
):
    from sbominator.services import notify

    allowed = notify.personal_kinds(user)
    if not allowed:
        return back(request, "/account", "Email notifications are for the security and license roles")
    mine = session.scalars(select(NotificationRule).where(NotificationRule.user_id == user.id)).first()
    if enabled != "1":
        if mine:
            mine.enabled = False
            session.commit()
        return back(request, "/account", "Email notifications turned off")
    if not user.is_sso:  # SSO users get their address from the identity provider
        email = email.strip()
        if "@" not in email or len(email) > 320 or any(c in email for c in " ,;<>\r\n"):
            return back(request, "/account", "Give a valid email address")
        user.email = email
    if not user.email:
        return back(request, "/account", "Your account has no email address at the identity provider")
    form, err = _rule_form(kinds, project_prefix, min_severity, digest_minutes, allowed)
    if form is None:
        return back(request, "/account", err)
    if mine is None:
        mine = NotificationRule(name=f"{user.username} (email)", channel="email", user_id=user.id,
                                created_by_id=user.id, cursor=notify.latest_event_id(session))
        session.add(mine)
    elif not mine.enabled:
        mine.cursor = notify.latest_event_id(session)
    for k, v in form.items():
        setattr(mine, k, v)
    mine.enabled, mine.failures, mine.next_attempt_at, mine.last_error = True, 0, None, ""
    session.commit()
    if not get_settings().smtp_host:
        return back(request, "/account", "Saved, but email is not set up on this server yet (ask an administrator)")
    return back(request, "/account", "Email notifications saved")


@router.post("/account/password", dependencies=[CSRF])
def account_password(
    request: Request, session: DB, user: CurrentUser,
    current: Annotated[str, Form()], new: Annotated[str, Form()], repeat: Annotated[str, Form()],
):
    if user.is_sso:
        return back(request, "/account", "You sign in with SSO: change your password there")
    if not verify_password(current, user.password_hash):
        return back(request, "/account", "The current password is wrong")
    if new != repeat:
        return back(request, "/account", "The new passwords do not match")
    if len(new) < MIN_PASSWORD_LENGTH:
        return back(request, "/account", f"Use at least {MIN_PASSWORD_LENGTH} characters")
    user.password_hash = hash_password(new)
    _audit(session, user, "password_changed", "user", user.id, username=user.username)
    session.commit()
    start_session(request.session, user)  # other sessions of this user end; this one goes on
    return back(request, "/account", "Password changed")


@router.post("/logout", dependencies=[CSRF])
def logout(request: Request):
    s = get_settings()
    sso, id_token = request.session.get("sso"), request.session.get("idt", "")
    request.session.clear()
    if sso and s.oidc_enabled and s.oidc_logout:
        from sbominator.services import oidc

        if s.oidc_redirect_uri:  # the public address, when a proxy hides it
            back_to = s.oidc_redirect_uri.split("/login/oidc/callback")[0] + "/login?signed_out=1"
        else:
            back_to = f"{request.url_for('login_form')}?signed_out=1"
        url = oidc.logout_url(back_to, id_token)
        if url:
            # not a 303 straight there: browsers apply the CSP form-action rule to a form's redirects, and would
            # silently stay on the page
            return render(request, "signing_out.html", None, url=url)
    return RedirectResponse("/login?signed_out=1", status_code=303)

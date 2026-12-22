"""Single sign-on with OpenID Connect (authorization code flow with PKCE).

Works with any standard provider: Microsoft Entra ID, Okta, Keycloak, Google, Authentik, ...
The ID token is verified (signature from the provider's JWKS, issuer, audience, expiry, nonce) before
anything from it is used. Users are created on their first login and their role follows their groups
(see services/groupsync.py) on every login.
"""

import base64
import logging
import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from sbominator import tls
from sbominator.config import get_settings
from sbominator.models import AuditEvent, User

log = logging.getLogger("sbominator.oidc")
ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]
_CACHE_SECONDS = 3600
_cache: dict[str, tuple[float, dict]] = {}
_transport: httpx.BaseTransport | None = None  # tests plug in a fake identity provider here


class OidcError(Exception):
    """Shown to the user on the login page; never contains tokens or secrets."""


def _http() -> httpx.Client:
    return httpx.Client(timeout=10, transport=_transport, headers={"User-Agent": "sbominator"}, verify=tls.context())


def _cached_json(url: str) -> dict:
    hit = _cache.get(url)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    try:
        with _http() as http:
            r = http.get(url)
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, ValueError) as e:
        log.warning("Single sign-on: %s could not be read: %s", url, e)
        raise OidcError("The sign-in service could not be reached. Try again in a moment.") from e
    _cache[url] = (time.monotonic() + _CACHE_SECONDS, data)
    return data


def discovery() -> dict:
    issuer = get_settings().oidc_issuer.rstrip("/")
    doc = _cached_json(f"{issuer}/.well-known/openid-configuration")
    if doc.get("issuer", "").rstrip("/") != issuer:
        raise OidcError("The sign-in service's configuration does not match SBOMINATOR_OIDC_ISSUER.")
    return doc


def clear_cache() -> None:
    _cache.clear()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def start(redirect_uri: str) -> tuple[str, dict]:
    """URL to send the browser to, and what to keep in the session until the callback."""
    s = get_settings()
    verifier = _b64(secrets.token_bytes(48))
    pending = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": verifier,
               "redirect_uri": redirect_uri, "at": time.time()}
    params = {
        "response_type": "code", "client_id": s.oidc_client_id, "redirect_uri": redirect_uri,
        "scope": s.oidc_scopes, "state": pending["state"], "nonce": pending["nonce"],
        "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
    }
    return f"{discovery()['authorization_endpoint']}?{urlencode(params)}", pending


def _verify(id_token: str, nonce: str) -> dict:
    s = get_settings()
    doc = discovery()
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as e:
        raise OidcError("The sign-in service returned an invalid token.") from e
    if header.get("alg") not in ALLOWED_ALGS:
        raise OidcError("The sign-in service signed the token with an unsupported algorithm.")
    keys = _cached_json(doc["jwks_uri"]).get("keys", [])
    key = next((k for k in keys if k.get("kid") == header.get("kid")), None)
    if key is None and header.get("kid"):  # keys rotated: fetch again once
        _cache.pop(doc["jwks_uri"], None)
        keys = _cached_json(doc["jwks_uri"]).get("keys", [])
        key = next((k for k in keys if k.get("kid") == header.get("kid")), None)
    if key is None and len(keys) == 1 and not header.get("kid"):
        key = keys[0]
    if key is None:
        raise OidcError("The token was signed with an unknown key.")
    try:
        claims = jwt.decode(id_token, jwt.PyJWK(key).key, algorithms=[header["alg"]], audience=s.oidc_client_id,
                            issuer=doc["issuer"], leeway=60, options={"require": ["exp", "iat", "sub"]})
    except jwt.PyJWTError as e:
        raise OidcError(f"The sign-in token was rejected ({e}).") from e
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OidcError("The sign-in token does not belong to this sign-in attempt.")
    return claims


def finish(pending: dict | None, state: str, code: str) -> tuple[dict, str]:
    """Exchange the code for tokens; returns the verified ID token claims and the ID token itself."""
    s = get_settings()
    if not pending or not secrets.compare_digest(pending.get("state", ""), state or ""):
        raise OidcError("The sign-in attempt expired or was started elsewhere. Please try again.")
    if time.time() - pending.get("at", 0) > 600:
        raise OidcError("The sign-in attempt took too long. Please try again.")
    doc = discovery()
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": pending["redirect_uri"],
            "client_id": s.oidc_client_id, "code_verifier": pending["verifier"]}
    if s.oidc_client_secret:
        data["client_secret"] = s.oidc_client_secret
    try:
        with _http() as http:
            r = http.post(doc["token_endpoint"], data=data, headers={"Accept": "application/json"})
            body = r.json() if r.content else {}
    except (httpx.HTTPError, ValueError) as e:
        log.warning("Single sign-on: the token endpoint could not be reached: %s", e)
        raise OidcError("The sign-in service could not be reached. Try again in a moment.") from e
    if r.status_code != 200 or "id_token" not in body:
        log.warning("Single sign-on: the token endpoint answered %s: %s", r.status_code,
                    body.get("error_description") or body.get("error") or "no id_token")
        raise OidcError(f"The sign-in service refused the login ({body.get('error', r.status_code)}).")
    return _verify(body["id_token"], pending["nonce"]), body["id_token"]


def logout_url(post_logout_redirect_uri: str, id_token: str = "") -> str | None:
    """Where to send the browser to sign out at the provider too (OIDC RP-initiated logout), or None if the
    provider has no end_session_endpoint or can't be reached. With the ID token Keycloak signs out at once;
    without it, it asks the person first."""
    try:
        endpoint = discovery().get("end_session_endpoint")
    except OidcError:
        return None
    if not endpoint:
        return None
    params = {"client_id": get_settings().oidc_client_id, "post_logout_redirect_uri": post_logout_redirect_uri}
    if id_token:
        params["id_token_hint"] = id_token
    return f"{endpoint}{'&' if '?' in endpoint else '?'}{urlencode(params)}"


@dataclass
class Identity:
    subject: str
    username: str
    name: str
    email: str
    groups: set[str]


def identity(claims: dict) -> Identity:
    s = get_settings()
    groups = claims.get(s.oidc_groups_claim) or []
    if isinstance(groups, str):
        groups = [groups]
    username = (claims.get(s.oidc_username_claim) or claims.get("preferred_username") or claims.get("email")
                or claims["sub"])
    return Identity(subject=str(claims["sub"]), username=str(username)[:100],
                    name=str(claims.get("name") or username)[:200], email=str(claims.get("email") or "")[:320],
                    groups={str(g) for g in groups})


def login(session: Session, ident: Identity) -> User:
    """Find or create the user for this identity and bring name, email, role and admin rights up to date.

    With group sync on, the directory decides (it also knows about nested AD groups); if it cannot be
    reached, the groups in the token are used so that sign-in keeps working.
    """
    from sbominator.services import groupsync

    s = get_settings()
    issuer = s.oidc_issuer.rstrip("/")
    user = session.scalars(select(User).where(User.oidc_issuer == issuer, User.oidc_subject == ident.subject)).first()
    if user is not None and not user.is_active:
        raise OidcError("Your account has been deactivated in SBOMinator.")
    groups = ident.groups
    source = groupsync.directory()
    if source is not None:
        try:
            entry = source.lookup(ident.subject if isinstance(source, groupsync.Keycloak) else None, ident.username)
        except groupsync.DirectoryError as e:
            log.warning("Directory not reachable at sign-in, using the token's groups: %s", e)
            entry = None
            source = None
        if source is not None:
            if entry is None or not entry.enabled:
                raise OidcError("Your account was not found or is disabled in the directory.")
            groups = entry.groups | ident.groups
    access, matched = groupsync.resolve(session, groups)
    if access is None:
        raise OidcError("Your account is not in a group that may use SBOMinator. Ask an administrator for access.")
    now = datetime.now(timezone.utc)
    if user is None:
        same_name = session.scalars(select(User).where(User.username == ident.username)).first()
        if same_name is not None and same_name.oidc_issuer == issuer and same_name.oidc_subject is None:
            # an administrator reset this account's SSO link (Admin → Users), so the next sign-in with the name
            # takes it over, e.g. after the user was recreated in Keycloak or AD and got a new id
            if not same_name.is_active:
                raise OidcError("Your account has been deactivated in SBOMinator.")
            same_name.oidc_subject = ident.subject
            session.add(AuditEvent(actor_user_id=same_name.id, action="sso_relinked", target_type="user",
                                   target_id=same_name.id, details={"username": same_name.username}))
            user = same_name
        elif same_name is not None and same_name.oidc_issuer:
            # never attach a new SSO identity to an account just because the name matches
            raise OidcError(f"An account named {ident.username!r} exists from an earlier single sign-on, with another "
                            "identity in the directory (the user was probably recreated there). Ask an administrator "
                            "to reset its SSO link under Admin → Users.")
        elif same_name is not None:
            raise OidcError(f"A local user named {ident.username!r} already exists. Ask an administrator to "
                            "rename or remove it.")
    if user is None:
        user = User(username=ident.username, display_name=ident.name, password_hash="!sso", roles=list(access.roles),
                    oidc_issuer=issuer, oidc_subject=ident.subject, email=ident.email,
                    is_active=True)
        session.add(user)
        session.flush()
        session.add(AuditEvent(actor_user_id=user.id, action="user_created", target_type="user", target_id=user.id,
                               details={"username": user.username, "roles": list(access.roles),
                                        "via": "sso", "groups": matched}))
    else:
        groupsync.apply(session, user, access, "sso sign-in")
        user.display_name, user.email = ident.name, ident.email
    user.last_login_at = now
    if source is not None:
        user.synced_at = now
    session.commit()
    return user

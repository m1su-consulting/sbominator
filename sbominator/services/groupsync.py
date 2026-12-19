"""Roles from groups, the way GitLab does it.

* Administrators add *group links* on the admin page: a group at the identity provider or directory gives
  its members a role (admin, owner or reporter). A user gets the highest of owner/reporter from all links
  that match, and administrator rights if any matching link is an admin link.
* At sign-in the groups come from the directory when group sync is on (Keycloak or LDAP/Active Directory),
  otherwise from the groups claim in the token.
* Group sync also runs on a schedule (hourly by default, like GitLab's LDAP group sync). It updates every
  SSO user's role, and blocks users who left all linked groups or were disabled or removed at the
  directory. They are unblocked as soon as they are back in a linked group.
* If the directory cannot be reached, nothing is changed and nobody is blocked.
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.models import AuditEvent, GroupLink, Role, User

log = logging.getLogger("sbominator.groupsync")

LINK_ROLES = ("admin", "owner", "reporter")
AD_IN_CHAIN = "1.2.840.113556.1.4.1941"  # LDAP_MATCHING_RULE_IN_CHAIN: nested group membership
AD_DISABLED = 0x2  # userAccountControl ACCOUNTDISABLE


class DirectoryError(Exception):
    """The directory could not be asked. Callers must not block anyone because of it."""


# ------------------------------------------------------------------ matching
def normalise(group: str) -> str:
    """Keycloak sends "/parent/child" or "child"; AD uses CNs; Entra ID uses object ids. Compare without case."""
    return group.strip().strip("/").lower()


def expand(groups: set[str]) -> set[str]:
    """Every name a group can be linked by: its full path, each parent path (members of a Keycloak subgroup
    are members of the parent too) and the plain name of each of those."""
    out: set[str] = set()
    for g in groups:
        parts = [p for p in normalise(g).split("/") if p]
        for i in range(1, len(parts) + 1):
            out.add("/".join(parts[:i]))
            out.add(parts[i - 1])
    return out


@dataclass(frozen=True)
class Access:
    role: Role
    is_admin: bool


def resolve(session: Session, groups: set[str]) -> tuple[Access | None, list[str]]:
    """The access these groups give, and the links that matched (for the audit log)."""
    names = expand(groups)
    matched = [link for link in session.scalars(select(GroupLink)) if normalise(link.group_name) in names]
    bootstrap = bool(names & {normalise(g) for g in get_settings().sso_admin_set})
    roles = {link.role for link in matched}
    is_admin = "admin" in roles or bootstrap
    if "owner" in roles:
        role = Role.owner
    elif "reporter" in roles or is_admin:
        role = Role.reporter  # an administrator can always look, but only owners decide
    else:
        return None, []
    labels = [f"{link.group_name}={link.role}" for link in matched] + (["SBOMINATOR_SSO_ADMIN_GROUPS"] * bootstrap)
    return Access(role, is_admin), labels


def apply(session: Session, user: User, access: Access, via: str) -> bool:
    """Give the user this access; returns True if anything changed. Writes audit events for changes."""
    changed = False
    if user.role != access.role:
        session.add(AuditEvent(actor_user_id=None, action="role_changed", target_type="user", target_id=user.id,
                               details={"username": user.username, "from": user.role.value,
                                        "to": access.role.value, "via": via}))
        user.role = access.role
        changed = True
    if user.is_admin != access.is_admin:
        session.add(AuditEvent(actor_user_id=None, action="admin_" + ("granted" if access.is_admin else "revoked"),
                               target_type="user", target_id=user.id,
                               details={"username": user.username, "via": via}))
        user.is_admin = access.is_admin
        changed = True
    if user.sync_blocked:
        session.add(AuditEvent(actor_user_id=None, action="user_sync_unblocked", target_type="user",
                               target_id=user.id, details={"username": user.username, "via": via}))
        user.sync_blocked = False
        changed = True
    return changed


def block(session: Session, user: User, reason: str) -> bool:
    if user.sync_blocked:
        return False
    user.sync_blocked = True
    session.add(AuditEvent(actor_user_id=None, action="user_sync_blocked", target_type="user", target_id=user.id,
                           details={"username": user.username, "reason": reason}))
    return True


# ------------------------------------------------------------------ directories
@dataclass
class Entry:
    username: str
    name: str = ""
    email: str = ""
    enabled: bool = True
    groups: set[str] = field(default_factory=set)


class Keycloak:
    """Keycloak Admin REST API with the OIDC client's service account. Keycloak user ids are the OIDC subject."""

    def __init__(self) -> None:
        s = get_settings()
        self.base = (s.keycloak_admin_url or self.admin_url_from_issuer(s.oidc_issuer)).rstrip("/")
        self._token: tuple[float, str] | None = None

    @staticmethod
    def admin_url_from_issuer(issuer: str) -> str:
        head, sep, realm = issuer.rstrip("/").rpartition("/realms/")
        if not sep:
            raise DirectoryError("Set SBOMINATOR_KEYCLOAK_ADMIN_URL: the issuer is not a Keycloak realm URL")
        return f"{head}/admin/realms/{realm}"

    def _http(self) -> httpx.Client:
        from sbominator.services import oidc

        return oidc._http()

    def _bearer(self) -> str:
        if self._token and self._token[0] > time.monotonic():
            return self._token[1]
        from sbominator.services import oidc

        s = get_settings()
        try:
            endpoint = oidc.discovery()["token_endpoint"]
            with self._http() as http:
                r = http.post(endpoint, data={"grant_type": "client_credentials", "client_id": s.oidc_client_id,
                                              "client_secret": s.oidc_client_secret})
            body = r.json()
            token = body["access_token"]
        except (oidc.OidcError, httpx.HTTPError, ValueError, KeyError) as e:
            raise DirectoryError("Keycloak refused the service account login. Turn on service accounts for "
                                 "the client and give it view-users and query-groups.") from e
        self._token = (time.monotonic() + max(int(body.get("expires_in", 60)) - 30, 10), token)
        return token

    def _get(self, path: str, **params) -> httpx.Response:
        try:
            with self._http() as http:
                r = http.get(f"{self.base}{path}", params=params,
                             headers={"Authorization": f"Bearer {self._bearer()}"})
        except httpx.HTTPError as e:
            raise DirectoryError(f"Keycloak could not be reached: {e}") from e
        if r.status_code not in (200, 404):
            raise DirectoryError(f"Keycloak answered {r.status_code} for {path}")
        return r

    def lookup(self, subject: str | None, username: str) -> Entry | None:
        if subject:
            r = self._get(f"/users/{subject}")
            user = r.json() if r.status_code == 200 else None
        else:
            r = self._get("/users", username=username, exact="true")
            user = next(iter(r.json()), None) if r.status_code == 200 else None
        if not user:
            return None
        groups: set[str] = set()
        first = 0
        while True:
            r = self._get(f"/users/{user['id']}/groups", briefRepresentation="true", first=first, max=200)
            page = r.json() if r.status_code == 200 else []
            groups |= {g.get("path") or g.get("name", "") for g in page}
            if len(page) < 200:
                break
            first += 200
        name = " ".join(x for x in (user.get("firstName"), user.get("lastName")) if x)
        return Entry(username=user.get("username", username), name=name, email=user.get("email") or "",
                     enabled=bool(user.get("enabled", True)), groups={g for g in groups if g})


# Tests replace this with a function returning an ldap3 Connection to a mock server.
_ldap_connect: Callable | None = None


def _tls_class():
    import ldap3

    class Tls(ldap3.Tls):
        """ldap3's TLS with SBOMinator's verifying context (sbominator.tls): public CAs, SBOMINATOR_CA_BUNDLE and
        SBOMINATOR_LDAP_CA_BUNDLE, host name checked during the handshake."""

        def wrap_socket(self, connection, do_handshake=False):
            from sbominator import tls

            connection.socket = tls.context(self.ca_certs_file or "").wrap_socket(
                connection.socket, server_side=False, do_handshake_on_connect=do_handshake,
                server_hostname=connection.server.host)

    return Tls


def _Tls(**kwargs):
    return _tls_class()(**kwargs)


class Ldap:
    """Active Directory (nested groups, disabled accounts) or any LDAP server with memberOf."""

    def _connection(self):
        if _ldap_connect is not None:
            return _ldap_connect()
        import ssl

        import ldap3

        s = get_settings()
        tls = _Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=s.ldap_ca_bundle or None)
        server = ldap3.Server(s.ldap_url, use_ssl=s.ldap_url.lower().startswith("ldaps://"), tls=tls,
                              get_info=ldap3.NONE, connect_timeout=10)
        bind = ldap3.AUTO_BIND_TLS_BEFORE_BIND if s.ldap_start_tls else ldap3.AUTO_BIND_NO_TLS
        return ldap3.Connection(server, user=s.ldap_bind_dn or None, password=s.ldap_bind_password or None,
                                auto_bind=bind, receive_timeout=10, raise_exceptions=True, read_only=True)

    @staticmethod
    def _first(entry, attr: str) -> str:
        value = entry.get("attributes", {}).get(attr)
        if isinstance(value, list):
            value = value[0] if value else ""
        return str(value or "")

    def lookup(self, subject: str | None, username: str) -> Entry | None:
        from ldap3 import SUBTREE
        from ldap3.core.exceptions import LDAPException
        from ldap3.utils.conv import escape_filter_chars
        from ldap3.utils.dn import parse_dn

        s = get_settings()
        attr = s.ldap_username_attribute
        try:
            conn = self._connection()
            try:
                conn.search(s.ldap_user_base, f"(&{s.ldap_user_filter}({attr}={escape_filter_chars(username)}))",
                            SUBTREE, attributes=[attr, "cn", "displayName", "mail", "userAccountControl", "memberOf"],
                            size_limit=2)
                found = [e for e in conn.response if e.get("type") == "searchResEntry"]
                if len(found) != 1:
                    return None
                user = found[0]
                groups: set[str] = set()
                if s.ldap_active_directory and s.ldap_group_base:
                    # all groups the user is in, also through other groups, in one query
                    conn.search(s.ldap_group_base,
                                f"(member:{AD_IN_CHAIN}:={escape_filter_chars(user['dn'])})", SUBTREE,
                                attributes=["cn"])
                    groups = {self._first(e, "cn") for e in conn.response if e.get("type") == "searchResEntry"}
                else:
                    base = s.ldap_group_base.lower().replace(" ", "")
                    for dn in user.get("attributes", {}).get("memberOf") or []:
                        if base and not dn.lower().replace(" ", "").endswith(base):
                            continue
                        groups.add(parse_dn(dn)[0][1])
            finally:
                conn.unbind()
        except LDAPException as e:
            raise DirectoryError(f"The LDAP server could not be asked: {e}") from e
        uac = self._first(user, "userAccountControl")
        enabled = not (s.ldap_active_directory and uac.isdigit() and int(uac) & AD_DISABLED)
        return Entry(username=self._first(user, attr) or username,
                     name=self._first(user, "displayName") or self._first(user, "cn"),
                     email=self._first(user, "mail"), enabled=enabled, groups={g for g in groups if g})


def directory() -> Keycloak | Ldap | None:
    kind = get_settings().group_sync
    return Keycloak() if kind == "keycloak" else Ldap() if kind == "ldap" else None


# ------------------------------------------------------------------ sync
def sync_user(session: Session, user: User, source: Keycloak | Ldap) -> str:
    """Bring one SSO user in line with the directory: 'updated', 'unchanged' or 'blocked'."""
    entry = source.lookup(user.oidc_subject if isinstance(source, Keycloak) else None, user.username)
    user.synced_at = datetime.now(timezone.utc)
    if entry is None:
        return "blocked" if block(session, user, "not found in the directory") else "unchanged"
    if not entry.enabled:
        return "blocked" if block(session, user, "disabled in the directory") else "unchanged"
    access, _ = resolve(session, entry.groups)
    if access is None:
        return "blocked" if block(session, user, "in no linked group") else "unchanged"
    if entry.name:
        user.display_name = entry.name[:200]
    if entry.email:
        user.email = entry.email[:320]
    return "updated" if apply(session, user, access, "group sync") else "unchanged"


def sync_all(session: Session) -> dict:
    """Sync every active SSO user. Stops without changing anything more if the directory goes away."""
    source = directory()
    stats = {"checked": 0, "updated": 0, "blocked": 0, "error": ""}
    if source is None:
        stats["error"] = "Group sync is off (SBOMINATOR_GROUP_SYNC)"
        return stats
    users = session.scalars(select(User).where(User.oidc_subject.is_not(None), User.is_active.is_(True))
                            .order_by(User.id)).all()
    for user in users:
        try:
            outcome = sync_user(session, user, source)
        except DirectoryError as e:
            session.rollback()
            stats["error"] = str(e)
            log.warning("Group sync stopped: %s", e)
            return stats
        stats["checked"] += 1
        if outcome != "unchanged":
            stats[outcome] += 1
    session.commit()
    log.info("Group sync: %(checked)s users checked, %(updated)s updated, %(blocked)s blocked", stats)
    return stats


def last_sync(session: Session) -> datetime | None:
    from sqlalchemy import func

    return session.scalar(select(func.max(User.synced_at)))

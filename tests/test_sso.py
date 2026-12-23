"""Single sign-on (OIDC), group links, the admin role and group sync from Keycloak and LDAP/AD."""

import json
import re
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import func, select

from sbominator.config import get_settings
from sbominator.models import AuditEvent, GroupLink, Role, User
from sbominator.services import groupsync, oidc
from tests.conftest import login, make_user

ISSUER = "https://sso.example.com/realms/acme"
CLIENT = "sbominator"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_JWK = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_KEY.public_key())), "kid": "k1", "alg": "RS256", "use": "sig"}


class FakeIdP:
    """Discovery, JWKS and token endpoint of an OIDC provider plus a small Keycloak Admin API."""

    def __init__(self):
        self.claims: dict = {}
        self.nonce = ""
        self.token_overrides: dict = {}
        self.kc_users: dict[str, dict] = {}  # id -> user representation (with "groups": [paths])
        self.kc_down = False
        self.requests: list[httpx.Request] = []

    def id_token(self, **extra) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": CLIENT, "sub": "u-1", "iat": now, "exp": now + 300, "nonce": self.nonce,
                  "preferred_username": "alice", "name": "Alice A", "email": "alice@example.com",
                  **self.claims, **extra}
        return jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": "k1"})

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(200, json={
                "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                "end_session_endpoint": f"{ISSUER}/protocol/openid-connect/logout",
                "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs"})
        if url.endswith("/protocol/openid-connect/certs"):
            return httpx.Response(200, json={"keys": [_JWK]})
        if url.endswith("/protocol/openid-connect/token"):
            form = parse_qs(request.content.decode())
            if form["grant_type"] == ["client_credentials"]:
                return httpx.Response(200, json={"access_token": "svc", "expires_in": 300})
            assert form["code"] == ["the-code"] and form["code_verifier"][0]
            return httpx.Response(200, json={"id_token": self.id_token(**self.token_overrides)})
        if "/admin/realms/acme/" in url:
            if self.kc_down:
                return httpx.Response(503)
            assert request.headers["Authorization"] == "Bearer svc"
            path = request.url.path.split("/admin/realms/acme")[1]
            parts = path.strip("/").split("/")
            user = self.kc_users.get(parts[1]) if len(parts) > 1 else None
            if len(parts) == 2:
                return httpx.Response(200, json=user) if user else httpx.Response(404)
            if len(parts) == 3 and parts[2] == "groups":
                if not user:
                    return httpx.Response(404)
                first = int(request.url.params.get("first", 0))
                groups = [{"id": p, "name": p.rsplit("/", 1)[-1], "path": p} for p in user["groups"]]
                return httpx.Response(200, json=groups[first:first + int(request.url.params.get("max", 100))])
        return httpx.Response(404)


@pytest.fixture
def idp(monkeypatch):
    fake = FakeIdP()
    s = get_settings()
    monkeypatch.setattr(s, "oidc_issuer", ISSUER)
    monkeypatch.setattr(s, "oidc_client_id", CLIENT)
    monkeypatch.setattr(s, "oidc_client_secret", "secret")
    monkeypatch.setattr(s, "sso_admin_groups", "")
    monkeypatch.setattr(s, "group_sync", "")
    monkeypatch.setattr(s, "local_login", True)
    monkeypatch.setattr(oidc, "_transport", httpx.MockTransport(fake.handler))
    oidc.clear_cache()
    yield fake
    oidc.clear_cache()


def link(session, group: str, role: str) -> None:
    session.add(GroupLink(group_name=group, role=role))
    session.commit()


def sso_login(client, idp, groups=None, **claims):
    """Run the browser side of the code flow; returns the callback response."""
    if groups is not None:
        claims["groups"] = groups
    idp.claims = claims
    r = client.get("/login/oidc?next=/packages", follow_redirects=False)
    assert r.status_code == 303, r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["code_challenge_method"] == ["S256"] and q["client_id"] == [CLIENT]
    idp.nonce = q["nonce"][0]
    return client.get(f"/login/oidc/callback?code=the-code&state={q['state'][0]}", follow_redirects=False)


def provider_logout(r) -> str:
    """Sign-out after SSO answers with a page that moves on to the provider (not a redirect, because of the CSP
    form-action rule); returns where it goes."""
    import html

    assert r.status_code == 200 and "location" not in r.headers, "a form's redirect to another site is blocked"
    return html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', r.text).group(1))


# ------------------------------------------------------------------ matching
def test_group_names_match_keycloak_paths_ad_cns_and_ids():
    names = groupsync.expand({"/Security/Owners", "CN-Style", "0b9e-guid"})
    assert {"security/owners", "security", "owners", "cn-style", "0b9e-guid"} <= names


def test_roles_combine_across_group_links(session, idp):
    link(session, "readers", "read")
    link(session, "/security/owners", "security")
    link(session, "lawyers", "license")
    link(session, "platform", "admin")
    link(session, "old-style", "owner")  # names from before 1.0 still work (FR-35)

    def roles(*groups):
        access = groupsync.resolve(session, set(groups))[0]
        return access and list(access.roles)

    assert roles("readers") == ["read"]
    assert roles("readers", "/security/owners") == ["security", "read"]
    assert roles("/security/owners", "lawyers") == ["security", "license"]  # both, not the "highest"
    assert roles("platform") == ["admin"]  # admin alone: can run the system and look, but decides nothing
    assert roles("/security/owners/eu") == ["security"]  # a subgroup inherits
    assert roles("old-style") == ["security"]
    assert roles("other") is None


# ------------------------------------------------------------------ sign-in
def test_login_page_shows_sso_button(client, idp):
    page = client.get("/login").text
    assert "Sign in with SSO" in page and 'name="password"' in page


def test_sso_login_creates_user_from_group_link(client, session, idp):
    link(session, "sbominator-readers", "reporter")
    r = sso_login(client, idp, groups=["sbominator-readers"])
    assert r.status_code == 303 and r.headers["location"] == "/packages"
    u = session.scalars(select(User).where(User.username == "alice")).one()
    assert (u.roles, u.is_sso, u.email, u.oidc_issuer) == (["read"], True, "alice@example.com", ISSUER)
    assert client.get("/packages").status_code == 200
    assert client.get("/admin").status_code == 403
    # password sign-in is impossible for SSO users
    assert client.post("/login", data={"username": "alice", "password": "!sso"}).status_code == 200


def test_role_follows_groups_on_every_login(client, session, idp):
    link(session, "readers", "reporter")
    link(session, "deciders", "owner")
    sso_login(client, idp, groups=["readers"])
    client.cookies.clear()
    sso_login(client, idp, groups=["readers", "deciders"])
    session.expire_all()
    u = session.scalars(select(User).where(User.username == "alice")).one()
    assert u.roles == ["security", "read"]
    assert session.scalars(select(AuditEvent).where(AuditEvent.action == "role_changed")).first()


def test_admin_group_link_and_bootstrap_admin_groups(client, session, idp, monkeypatch):
    monkeypatch.setattr(get_settings(), "sso_admin_groups", "it-admins")
    assert sso_login(client, idp, groups=["it-admins"]).status_code == 303
    assert client.get("/admin").status_code == 200
    u = session.scalars(select(User).where(User.username == "alice")).one()
    assert u.roles == ["admin"]


def test_user_in_no_linked_group_is_refused(client, session, idp):
    link(session, "readers", "reporter")
    r = sso_login(client, idp, groups=["marketing"])
    assert r.status_code == 403 and "not in a group" in r.text
    assert session.scalars(select(User)).first() is None


def test_bad_tokens_are_rejected(client, session, idp):
    link(session, "readers", "reporter")
    idp.token_overrides = {"aud": "someone-else"}
    assert sso_login(client, idp, groups=["readers"]).status_code == 403
    idp.token_overrides = {"nonce": "replayed"}
    assert sso_login(client, idp, groups=["readers"]).status_code == 403
    idp.token_overrides = {"iss": "https://evil.example.com"}
    assert sso_login(client, idp, groups=["readers"]).status_code == 403
    # a callback without the matching state is refused
    client.get("/login/oidc", follow_redirects=False)
    assert client.get("/login/oidc/callback?code=the-code&state=forged").status_code == 403
    assert session.scalars(select(User)).first() is None


def test_sso_never_takes_over_a_local_account(client, session, idp):
    make_user(session, "alice", Role.security)
    link(session, "readers", "reporter")
    r = sso_login(client, idp, groups=["readers"])
    assert r.status_code == 403 and "local user" in r.text


def test_local_login_can_be_turned_off(client, session, idp, monkeypatch):
    make_user(session, "bob", Role.security)
    monkeypatch.setattr(get_settings(), "local_login", False)
    page = client.get("/login").text
    assert 'name="password"' not in page and "Sign in with SSO" in page
    r = client.post("/login", data={"username": "bob", "password": "password123"}, follow_redirects=False)
    assert r.status_code == 403


# ------------------------------------------------------------------ admin role and group links UI
def test_admin_without_security_cannot_decide(client, session):
    make_user(session, "ops", Role.read, admin=True)
    make_user(session, "dec", Role.security, admin=False)
    csrf = login(client, "ops")
    assert client.get("/admin").status_code == 200
    assert "needs the security role" in client.get("/admin").text
    r = client.post("/admin/policy", data={"csrf": csrf, "note": "test"}, files={"file": ("p.json", b"{}")})
    assert r.status_code == 403
    client.post("/logout", data={"csrf": csrf})
    login(client, "dec")
    assert client.get("/admin").status_code == 403


def test_admin_manages_group_links(client, session):
    make_user(session, "ops", Role.read, admin=True)
    csrf = login(client, "ops")
    r = client.post("/admin/group-links", data={"csrf": csrf, "group_name": "/security/owners", "role": "owner"})
    assert "now get security" in r.text  # an old name is stored as its new one
    r = client.post("/admin/group-links", data={"csrf": csrf, "group_name": "Security/Owners", "role": "admin"})
    assert "already linked" in r.text
    assert client.post("/admin/group-links", data={"csrf": csrf, "group_name": "x", "role": "root"}).text.count(
        "Give a group and a role")
    page = client.get("/admin").text
    assert "/security/owners" in page
    lid = session.scalars(select(GroupLink)).one().id
    client.post(f"/admin/group-links/{lid}/delete", data={"csrf": csrf})
    assert session.scalars(select(GroupLink)).first() is None
    actions = {e.action for e in session.scalars(select(AuditEvent))}
    assert {"group_link_added", "group_link_removed"} <= actions


def test_admin_sets_roles_for_local_users(client, session):
    me = make_user(session, "ops", Role.security)
    other = make_user(session, "carol", Role.read)
    csrf = login(client, "ops")
    client.post(f"/admin/users/{other.id}/roles", data={"csrf": csrf, "roles": ["license", "admin"]})
    session.refresh(other)
    assert other.roles == ["admin", "license"]
    client.post(f"/admin/users/{other.id}/roles", data={"csrf": csrf})  # nothing ticked: read only
    session.refresh(other)
    assert other.roles == ["read"]
    assert "Unknown role" in client.post(f"/admin/users/{other.id}/roles", data={"csrf": csrf, "roles": ["boss"]}).text
    assert "own admin role" in client.post(f"/admin/users/{me.id}/roles", data={"csrf": csrf, "roles": ["read"]}).text
    client.post("/admin/users", data={"csrf": csrf, "username": "dave", "password": "x" * 12,
                                      "roles": ["security", "license"]})
    assert session.scalars(select(User).where(User.username == "dave")).one().roles == ["security", "license"]
    assert any(e.action == "role_changed" for e in session.scalars(select(AuditEvent)))


# ------------------------------------------------------------------ Keycloak group sync
@pytest.fixture
def keycloak(idp, monkeypatch):
    monkeypatch.setattr(get_settings(), "group_sync", "keycloak")
    monkeypatch.setattr(get_settings(), "keycloak_admin_url", "")
    idp.kc_users["u-1"] = {"id": "u-1", "username": "alice", "firstName": "Alice", "lastName": "Andersson",
                           "email": "alice@corp.example", "enabled": True, "groups": ["/sec/readers"]}
    return idp


def test_keycloak_admin_url_from_issuer():
    assert groupsync.Keycloak.admin_url_from_issuer("https://kc/auth/realms/acme/") == "https://kc/auth/admin/realms/acme"
    with pytest.raises(groupsync.DirectoryError):
        groupsync.Keycloak.admin_url_from_issuer("https://login.microsoftonline.com/t/v2.0")


def test_keycloak_groups_decide_at_login(client, session, keycloak):
    link(session, "readers", "reporter")
    link(session, "/sec/owners", "owner")
    keycloak.kc_users["u-1"]["groups"] = ["/sec/owners"]
    # the token carries no groups at all: Keycloak is asked
    assert sso_login(client, keycloak).status_code == 303
    u = session.scalars(select(User).where(User.username == "alice")).one()
    assert u.roles == ["security"] and u.synced_at is not None


def test_keycloak_disabled_user_cannot_sign_in(client, session, keycloak):
    link(session, "readers", "reporter")
    keycloak.kc_users["u-1"]["enabled"] = False
    assert sso_login(client, keycloak, groups=["readers"]).status_code == 403


def test_login_falls_back_to_token_groups_when_keycloak_is_down(client, session, keycloak):
    link(session, "readers", "reporter")
    keycloak.kc_down = True
    assert sso_login(client, keycloak, groups=["readers"]).status_code == 303


def test_keycloak_sync_updates_blocks_and_unblocks(client, session, keycloak):
    link(session, "readers", "reporter")
    link(session, "owners", "owner")
    sso_login(client, keycloak)
    assert client.get("/packages").status_code == 200

    keycloak.kc_users["u-1"]["groups"] = ["/sec/readers", "/sec/owners"]
    assert groupsync.sync_all(session) == {"checked": 1, "updated": 1, "blocked": 0, "error": ""}
    u = session.scalars(select(User)).one()
    assert u.roles == ["security", "read"] and u.display_name == "Alice Andersson" and u.email == "alice@corp.example"

    # left every linked group: blocked at once, the open browser session stops working
    keycloak.kc_users["u-1"]["groups"] = ["/marketing"]
    assert groupsync.sync_all(session)["blocked"] == 1
    session.refresh(u)
    assert u.sync_blocked
    assert client.get("/packages", follow_redirects=False).status_code == 303

    # Keycloak unreachable: nothing changes
    keycloak.kc_down = True
    assert groupsync.sync_all(session)["error"]
    session.refresh(u)
    assert u.sync_blocked
    keycloak.kc_down = False

    keycloak.kc_users["u-1"]["groups"] = ["/sec/readers"]
    assert groupsync.sync_all(session)["updated"] == 1
    session.refresh(u)
    assert not u.sync_blocked and u.roles == ["read"]

    del keycloak.kc_users["u-1"]  # deleted in Keycloak
    groupsync.sync_all(session)
    session.refresh(u)
    assert u.sync_blocked
    actions = [e.action for e in session.scalars(select(AuditEvent).order_by(AuditEvent.id))]
    assert actions.count("user_sync_blocked") == 2 and "user_sync_unblocked" in actions


def test_sync_now_button(client, session, keycloak):
    make_user(session, "root", Role.security)
    csrf = login(client, "root")
    assert "Sync now" in client.get("/admin").text
    assert "0 user(s) checked" in client.post("/admin/group-sync", data={"csrf": csrf}).text


def test_sync_is_off_without_a_source(session, idp):
    assert groupsync.sync_all(session)["error"]


# ------------------------------------------------------------------ LDAP / Active Directory
BASE = "DC=corp,DC=example"


@pytest.fixture
def ldap_server(monkeypatch, idp):
    import ldap3

    server = ldap3.Server("mock_ad")
    conn = ldap3.Connection(server, user=f"CN=svc,{BASE}", password="pw", client_strategy=ldap3.MOCK_SYNC)
    conn.strategy.add_entry(f"CN=svc,{BASE}", {"userPassword": "pw", "objectClass": "person", "sAMAccountName": "svc"})
    conn.strategy.add_entry(f"CN=Alice A,OU=Users,{BASE}", {
        "objectClass": "person", "sAMAccountName": "alice", "displayName": "Alice A", "mail": "alice@corp.example",
        "userAccountControl": "512",
        "memberOf": [f"CN=SBOM Owners,OU=Groups,{BASE}", f"CN=Elsewhere,OU=Other,{BASE}"]})
    s = get_settings()
    monkeypatch.setattr(s, "group_sync", "ldap")
    monkeypatch.setattr(s, "ldap_user_base", f"OU=Users,{BASE}")
    monkeypatch.setattr(s, "ldap_group_base", f"OU=Groups,{BASE}")
    monkeypatch.setattr(s, "ldap_active_directory", False)

    def connect():
        conn.bind()
        return conn

    monkeypatch.setattr(groupsync, "_ldap_connect", connect)
    return conn


def test_ldap_memberof_groups_inside_group_base(ldap_server):
    entry = groupsync.Ldap().lookup(None, "alice")
    assert entry.groups == {"SBOM Owners"} and entry.email == "alice@corp.example" and entry.enabled
    assert groupsync.Ldap().lookup(None, "nobody") is None


def test_ldap_login_and_sync(client, session, idp, ldap_server):
    link(session, "sbom owners", "owner")
    assert sso_login(client, idp, groups=[]).status_code == 303  # the token has no groups: AD is asked
    u = session.scalars(select(User)).one()
    assert u.roles == ["security"] and u.display_name == "Alice A"
    dn = next(k for k in ldap_server.strategy.connection.server.dit if k.lower().startswith("cn=alice a"))
    ldap_server.strategy.connection.server.dit[dn]["memberOf"] = []  # removed from the group in AD
    assert groupsync.sync_all(session)["blocked"] == 1


def test_active_directory_nested_groups_and_disabled_accounts(monkeypatch):
    """AD answers nested membership with the in-chain matching rule; a disabled account is not enabled."""
    s = get_settings()
    monkeypatch.setattr(s, "ldap_user_base", f"OU=Users,{BASE}")
    monkeypatch.setattr(s, "ldap_group_base", f"OU=Groups,{BASE}")
    monkeypatch.setattr(s, "ldap_active_directory", True)
    searches = []

    class FakeConn:
        response: list = []

        def search(self, base, flt, scope, attributes, size_limit=0):
            searches.append((base, flt))
            if base.startswith("OU=Users"):
                self.response = [{"type": "searchResEntry", "dn": f"CN=Bo (x),OU=Users,{BASE}",
                                  "attributes": {"sAMAccountName": "bo", "cn": "Bo", "userAccountControl": 514}}]
            else:
                self.response = [{"type": "searchResEntry", "dn": "x", "attributes": {"cn": "SBOM Owners"}},
                                 {"type": "searchResEntry", "dn": "y", "attributes": {"cn": ["Nested"]}}]

        def unbind(self):
            pass

    monkeypatch.setattr(groupsync, "_ldap_connect", FakeConn)
    entry = groupsync.Ldap().lookup(None, "bo*")
    assert entry.groups == {"SBOM Owners", "Nested"} and not entry.enabled
    assert "(sAMAccountName=bo\\2a)" in searches[0][1]  # filter input is escaped
    assert searches[1] == (f"OU=Groups,{BASE}", f"(member:1.2.840.113556.1.4.1941:=CN=Bo \\28x\\29,OU=Users,{BASE})")


@pytest.mark.parametrize("target", ["//evil.example", "/\\evil.example", "https://evil.example", "/\tx"])
def test_login_never_redirects_off_site(client, session, target):
    make_user(session, "bob", Role.read)
    r = client.post("/login", data={"username": "bob", "password": "password123", "next": target},
                    follow_redirects=False)
    assert r.headers["location"] == "/"


# ------------------------------------------------------------------ root account
def test_init_creates_root_once_without_a_password(session, capsys, monkeypatch, client):
    from sbominator.cli import main

    monkeypatch.setattr(get_settings(), "initial_root_password", "")
    assert main(["init"]) == 0
    assert "set-password root" in capsys.readouterr().out
    root = session.scalars(select(User)).one()
    assert (root.username, root.roles, root.password_hash) == ("root", ["admin", "security", "license", "read"], "!")
    assert main(["init"]) == 0 and capsys.readouterr().out == ""  # never again
    # no password, no way in, until set-password
    r = client.post("/login", data={"username": "root", "password": "!"}, follow_redirects=False)
    assert r.status_code == 200
    assert main(["set-password", "root", "--password", "first-root-pass"]) == 0
    login(client, "root", "first-root-pass")


def test_init_uses_given_password_and_nothing_when_users_exist(session, monkeypatch, capsys):
    from sbominator.cli import main

    make_user(session, "existing", Role.security)
    assert main(["init"]) == 0
    assert session.scalars(select(User).where(User.username == "root")).first() is None
    session.execute(__import__("sqlalchemy").text("DELETE FROM users"))
    session.commit()
    monkeypatch.setattr(get_settings(), "initial_root_password", "root-password-123")
    assert main(["init"]) == 0 and "set-password" not in capsys.readouterr().out
    login_ok = session.scalars(select(User).where(User.username == "root")).one()
    from sbominator.security import verify_password

    assert verify_password("root-password-123", login_ok.password_hash)
    monkeypatch.setattr(get_settings(), "initial_root_password", "short")
    session.execute(__import__("sqlalchemy").text("DELETE FROM users"))
    session.commit()
    with pytest.raises(RuntimeError):
        main(["init"])


def test_root_signs_in_without_groups_even_with_local_login_off(client, session, idp, monkeypatch):
    make_user(session, "root", Role.security)
    make_user(session, "bob", Role.security)
    monkeypatch.setattr(get_settings(), "local_login", False)
    page = client.get("/login").text
    assert "Sign in as root" in page and 'name="username" autocomplete' not in page
    assert 'value="root"' in client.get("/login?root=1").text
    r = client.post("/login", data={"username": "bob", "password": "password123"}, follow_redirects=False)
    assert r.status_code == 403
    r = client.post("/login", data={"username": "root", "password": "password123"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/admin").status_code == 200
    monkeypatch.setattr(get_settings(), "root_login", False)
    client.cookies.clear()
    r = client.post("/login", data={"username": "root", "password": "password123"}, follow_redirects=False)
    assert r.status_code == 403


def test_root_cannot_be_deactivated_or_demoted(client, session):
    root = make_user(session, "root", Role.security)
    make_user(session, "ops", Role.read, admin=True)
    csrf = login(client, "ops")
    assert "cannot be deactivated" in client.post(f"/admin/users/{root.id}/toggle", data={"csrf": csrf}).text
    assert "always has every role" in client.post(f"/admin/users/{root.id}/roles",
                                                  data={"csrf": csrf, "roles": ["read"]}).text
    session.refresh(root)
    assert root.is_active and root.is_admin


def test_change_password_and_cli_reset(client, session, capsys):
    from sbominator.cli import main

    make_user(session, "root", Role.security)
    csrf = login(client, "root")
    assert "Change password" in client.get("/account").text
    form = {"csrf": csrf, "current": "wrong", "new": "n" * 12, "repeat": "n" * 12}
    assert "current password is wrong" in client.post("/account/password", data=form).text
    form["current"] = "password123"
    assert "do not match" in client.post("/account/password", data={**form, "repeat": "x" * 12}).text
    assert "at least" in client.post("/account/password", data={**form, "new": "short", "repeat": "short"}).text
    assert "Password changed" in client.post("/account/password", data=form).text
    client.post("/logout", data={"csrf": csrf})
    login(client, "root", "n" * 12)
    assert main(["set-password", "root", "--password", "back-in-again-1"]) == 0
    assert main(["set-password", "nobody", "--password", "back-in-again-1"]) == 1
    assert main(["set-password", "root", "--password", "short"]) == 1
    client.cookies.clear()
    login(client, "root", "back-in-again-1")


def test_sso_user_has_no_password_to_change(client, session, idp):
    link(session, "readers", "reporter")
    sso_login(client, idp, groups=["readers"])
    page = client.get("/account").text
    assert "single sign-on" in page and "Change password" not in page
    csrf = __import__("re").search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = client.post("/account/password", data={"csrf": csrf, "current": "!sso", "new": "x" * 12, "repeat": "x" * 12})
    assert "change your password there" in r.text


def test_cli_length_message_matches_the_rule():
    from sbominator.cli import TOO_SHORT
    from sbominator.security import MIN_PASSWORD_LENGTH

    assert f" {MIN_PASSWORD_LENGTH} " in TOO_SHORT


def test_sign_in_goes_straight_to_sso_with_auto_redirect(client, session, idp, monkeypatch):
    make_user(session, "root", Role.security)
    monkeypatch.setattr(get_settings(), "sso_auto_redirect", True)
    monkeypatch.setattr(get_settings(), "local_login", False)
    # a page that needs sign-in -> /login -> straight on to SSO, keeping where the person was going
    r = client.get("/packages", follow_redirects=False)
    r = client.get(r.headers["location"], follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login/oidc?next=%2Fpackages"
    r = client.get("/login?next=https://evil.example/", follow_redirects=False)
    assert r.headers["location"] == "/login/oidc?next=%2F"
    link(session, "devs", "read")
    assert sso_login(client, idp, groups=["devs"], preferred_username="dana").status_code == 303
    # signing out shows the page instead of signing straight in again
    csrf = client.get("/account").text.split('name="csrf" value="')[1].split('"')[0]
    r = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    back_to = parse_qs(urlparse(provider_logout(r)).query)["post_logout_redirect_uri"][0]  # via the provider
    page = client.get(urlparse(back_to).path + "?" + urlparse(back_to).query, follow_redirects=False)
    assert page.status_code == 200 and "You are signed out." in page.text and "/login/oidc" in page.text
    # root's way in: username and password at /login/local
    page = client.get("/login/local").text
    assert 'value="root"' in page and 'type="password"' in page
    r = client.post("/login", data={"username": "root", "password": "password123"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/admin").status_code == 200


def test_login_local_shows_the_full_form_when_local_login_is_on(client, idp, monkeypatch):
    monkeypatch.setattr(get_settings(), "sso_auto_redirect", True)
    page = client.get("/login/local").text
    assert 'name="username" autocomplete' in page
    monkeypatch.setattr(get_settings(), "local_login", False)
    monkeypatch.setattr(get_settings(), "root_login", False)
    assert client.get("/login/local").status_code == 404


def test_auto_redirect_needs_sso(monkeypatch):
    from sbominator.config import Settings

    s = Settings(secret_key="x" * 40, sso_auto_redirect=True)
    with pytest.raises(RuntimeError, match="AUTO_REDIRECT"):
        s.validate_for_startup()


def test_user_recreated_in_the_directory_is_linked_again_after_an_admin_reset(client, session, idp):
    link(session, "readers", "read")
    assert sso_login(client, idp, groups=["readers"], sub="old-id").status_code == 303
    client.get("/logout")
    # alice was deleted and created again in Keycloak: same name, new id
    r = sso_login(client, idp, groups=["readers"], sub="new-id")
    assert r.status_code == 403 and "with another identity in the directory" in r.text
    alice = session.scalars(select(User).where(User.username == "alice")).one()
    assert alice.oidc_subject == "old-id"

    make_user(session, "ada", Role.admin, admin=True)
    csrf = login(client, "ada")
    assert "Reset SSO link" in client.get("/admin").text
    client.post(f"/admin/users/{alice.id}/reset-sso", data={"csrf": csrf})
    session.expire_all()
    assert alice.oidc_subject is None and "linked again at next sign-in" in client.get("/admin").text
    client.get("/logout")

    assert sso_login(client, idp, groups=["readers"], sub="new-id").status_code == 303
    session.expire_all()
    assert alice.oidc_subject == "new-id"  # the same account, with its history
    assert session.scalar(select(func.count()).select_from(User).where(User.username == "alice")) == 1


def test_sign_out_also_signs_out_at_the_provider(client, session, idp, monkeypatch):
    """Otherwise "Sign in with SSO" signs the same person in again at once, and nobody can switch user."""
    link(session, "readers", "read")
    assert sso_login(client, idp, groups=["readers"]).status_code == 303
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/").text).group(1)
    r = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    url = provider_logout(r)
    q = parse_qs(urlparse(url).query)
    assert url.startswith(f"{ISSUER}/protocol/openid-connect/logout?")
    assert q["client_id"] == [CLIENT] and q["id_token_hint"][0].count(".") == 2
    assert q["post_logout_redirect_uri"][0].endswith("://testserver/login?signed_out=1")
    assert client.get("/", follow_redirects=False).status_code in (302, 303, 401)  # signed out here too

    # behind a proxy, the public address comes from SBOMINATOR_OIDC_REDIRECT_URI
    monkeypatch.setattr(get_settings(), "oidc_redirect_uri", "https://sbom.example/login/oidc/callback")
    assert sso_login(client, idp, groups=["readers"]).status_code == 303
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/").text).group(1)
    r = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    assert parse_qs(urlparse(provider_logout(r)).query)["post_logout_redirect_uri"] == [
        "https://sbom.example/login?signed_out=1"]

    # turned off, or a local sign-in: only SBOMinator's own session ends
    monkeypatch.setattr(get_settings(), "oidc_logout", False)
    assert sso_login(client, idp, groups=["readers"]).status_code == 303
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/").text).group(1)
    assert client.post("/logout", data={"csrf": csrf}, follow_redirects=False).headers["location"] == \
        "/login?signed_out=1"
    monkeypatch.setattr(get_settings(), "oidc_logout", True)
    make_user(session, "localroot", Role.admin)
    csrf = login(client, "localroot")
    assert client.post("/logout", data={"csrf": csrf}, follow_redirects=False).headers["location"] == \
        "/login?signed_out=1"

from sqlalchemy import select

from sbominator.models import ApiKey, Origin, Package, PackageVersion, Role, Status, User
from tests.conftest import fixture, login, make_user


def _setup(client, session, api_key):
    client.post("/api/v1/sbom?project=acme/app", content=fixture("cyclonedx.json"), headers={"X-API-Key": api_key})
    make_user(session, "olle", Role.security)
    return login(client, "olle")


def test_package_origin_version_and_errors(client, session, api_key):
    csrf = _setup(client, session, api_key)
    pkg = session.scalars(select(Package).where(Package.key == "pkg:npm/lodash")).one()
    r = client.post(f"/packages/{pkg.id}", data={"csrf": csrf, "action": "origin", "origin": "internal"})
    assert "Origin updated" in r.text
    assert client.post(f"/packages/{pkg.id}", data={"csrf": csrf, "action": "nope"}).status_code == 400
    assert client.post("/packages/99999", data={"csrf": csrf, "action": "allowed"}).status_code == 404
    assert client.get("/packages/99999").status_code == 404
    ver = session.scalars(select(PackageVersion).where(PackageVersion.package_id == pkg.id)).one()
    r = client.post(f"/versions/{ver.id}", data={"csrf": csrf, "override": "blocked", "note": "bad build"})
    assert "Version 4.17.21: blocked" in r.text
    assert client.post(f"/versions/{ver.id}", data={"csrf": csrf, "override": "x"}).status_code == 400
    assert client.post("/versions/99999", data={"csrf": csrf, "override": "inherit"}).status_code == 404
    session.expire_all()
    assert session.get(Package, pkg.id).origin == Origin.internal
    assert session.get(PackageVersion, ver.id).status_override == Status.blocked
    assert "nothing selected" in client.post("/packages/review", data={"csrf": csrf, "action": "allowed"}).text.lower()
    assert client.post("/packages/review", data={"csrf": csrf, "action": "x", "ids": [pkg.id]}).status_code == 400


def test_project_pages_and_filters(client, session, api_key):
    _setup(client, session, api_key)
    assert "acme/app" in client.get("/projects?only=new").text
    assert "acme/app" not in client.get("/projects?only=blocked").text
    page = client.get("/projects/1?new=1&q=lodash&status=unverified").text
    assert "pkg:npm/lodash" in page and "tslib" not in page
    assert client.get("/projects/999").status_code == 404
    listing = client.get("/packages?status=unverified&origin=third_party&q=lod&page=1").text
    assert ">lodash<" in listing
    assert client.get("/audit?page=2").status_code == 200


def test_admin_users_and_keys(client, session, api_key):
    csrf = _setup(client, session, api_key)
    r = client.post("/admin/users", data={"csrf": csrf, "username": "rita", "password": "a-long-password",
                                          "roles": ["read"], "display_name": "Rita"})
    assert "Created rita (read)" in r.text
    assert "already exists" in client.post("/admin/users", data={
        "csrf": csrf, "username": "rita", "password": "a-long-password", "roles": ["read"]}).text
    rita = session.scalars(select(User).where(User.username == "rita")).one()
    assert "rita deactivated" in client.post(f"/admin/users/{rita.id}/toggle", data={"csrf": csrf}).text
    me = session.scalars(select(User).where(User.username == "olle")).one()
    assert "cannot deactivate yourself" in client.post(f"/admin/users/{me.id}/toggle", data={"csrf": csrf}).text
    assert client.post("/admin/users/9999/toggle", data={"csrf": csrf}).status_code == 404

    assert "Give the key a name" in client.post("/admin/keys", data={"csrf": csrf, "name": " "}).text
    key = session.scalars(select(ApiKey)).first()
    assert "Revoked" in client.post(f"/admin/keys/{key.id}/revoke", data={"csrf": csrf}).text
    assert client.post("/admin/keys/9999/revoke", data={"csrf": csrf}).status_code == 404
    assert client.post("/api/v1/check", content=b"{}", headers={"X-API-Key": api_key}).status_code == 401


def test_logout_and_login_redirect(client, session):
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    assert client.get("/login", follow_redirects=False).status_code == 303
    r = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/login?signed_out=1"
    r = client.post("/login", data={"username": "olle", "password": "password123", "next": "//evil.example"},
                    follow_redirects=False)
    assert r.headers["location"] == "/"


def test_static_links_change_when_the_files_change(client):
    # edge and release candidates keep one version number, so the link must follow the files, not the version
    from sbominator.web.common import _static_hash, templates

    page = client.get("/login").text
    assert f"/static/app.css?v={_static_hash()}" in page
    assert templates.env.globals["static_hash"] == _static_hash()

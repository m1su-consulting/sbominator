from sqlalchemy import select

from sbominator.models import AuditEvent, Package, Role, Status
from tests.conftest import fixture, login, make_user


def _seed(client, api_key):
    client.post("/api/v1/sbom?project=acme/payments/api", content=fixture("cyclonedx.json"),
                headers={"X-API-Key": api_key})
    client.post("/api/v1/sbom?project=other/tool", content=fixture("cyclonedx.xml"), headers={"X-API-Key": api_key})


def test_redirects_to_login(client):
    r = client.get("/packages", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_wrong_password(client, session):
    make_user(session, "rita", Role.read)
    r = client.post("/login", data={"username": "rita", "password": "wrong"})
    assert "Wrong username or password" in r.text


def test_reporter_can_view_and_filter_but_not_decide(client, session, api_key):
    make_user(session, "rita", Role.read)
    _seed(client, api_key)
    csrf = login(client, "rita")
    page = client.get("/packages?project=acme").text  # "Open in Dependencies" on a project's page
    assert ">lodash<" in page and ">requests<" not in page and "Used in project" in page
    assert "NEW" in page and "Block selected" not in page
    assert ">requests<" in client.get("/packages?project=other").text
    assert ">lodash<" not in client.get("/packages?project=acm").text  # whole path segments only
    # the package path filter matches from the start of the path; the free-text search from the start of a word
    assert ">lodash<" in client.get("/packages?path=LOD").text
    assert ">lodash<" not in client.get("/packages?path=dash").text
    assert ">lodash<" in client.get("/packages?q=lod").text
    assert ">lodash<" not in client.get("/packages?q=odash").text
    assert ">lodash<" in client.get("/packages?q=npm/lod").text
    assert "acme/payments/api" in client.get("/projects?q=acme").text
    assert client.get("/admin").status_code == 403
    pkg = session.scalars(select(Package)).first()
    r = client.post("/packages/review", data={"csrf": csrf, "note": "test", "action": "blocked", "ids": [pkg.id]})
    assert r.status_code == 403


def test_owner_bulk_block_and_audit(client, session, api_key):
    owner = make_user(session, "olle", Role.security)
    _seed(client, api_key)
    csrf = login(client, "olle")
    ids = [p.id for p in session.scalars(select(Package).where(Package.purl_type == "pypi"))]
    r = client.post("/packages/review", data={"csrf": csrf, "action": "blocked", "ids": ids, "note": "no python"},
                    follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    for p in session.scalars(select(Package).where(Package.id.in_(ids))):
        assert p.status == Status.blocked and p.reviewed_by_id == owner.id and p.note == "no python"
    assert len(session.scalars(select(AuditEvent).where(AuditEvent.target_type == "package")).all()) == 2
    body = client.post("/api/v1/check", content=fixture("cyclonedx.xml"), headers={"X-API-Key": api_key}).json()
    assert body["verdict"] == "blocked"
    # pages render
    for url in ["/", "/packages", f"/packages/{ids[0]}", "/projects", "/projects/1", "/audit", "/admin"]:
        assert client.get(url).status_code == 200, url


def test_csrf_required(client, session, api_key):
    make_user(session, "olle", Role.security)
    _seed(client, api_key)
    login(client, "olle")
    r = client.post("/packages/review", data={"csrf": "bad", "action": "allowed", "ids": [1]})
    assert r.status_code == 400


def test_owner_creates_api_key_shown_once(client, session):
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    page = client.post("/admin/keys", data={"csrf": csrf, "name": "gha"}).text
    assert "sbom_" in page and "Copy it now" in page
    assert "Copy it now" not in client.get("/admin").text


def test_redirects_stay_on_this_site(client, session, api_key):
    make_user(session, "olle", Role.security)
    _seed(client, api_key)
    csrf = login(client, "olle")
    for evil in ["https://evil.example/", "//evil.example/", "/\\evil.example/", "evil"]:
        for ids in ([], [session.scalars(select(Package)).first().id]):
            r = client.post("/packages/review", data={"csrf": csrf, "note": "test", "action": "allowed", "ids": ids,
                                                      "return_to": evil}, follow_redirects=False)
            assert r.status_code == 303 and r.headers["location"] == "/packages", (evil, ids)
    r = client.post("/packages/review", data={"csrf": csrf, "note": "test", "action": "allowed", "ids": [],
                                              "return_to": "/packages?q=lodash"}, follow_redirects=False)
    assert r.headers["location"] == "/packages?q=lodash"
    client.cookies.clear()
    for evil in ["https://evil.example/", "//evil.example/", "/\\evil.example/"]:
        r = client.post(f"/login?next={evil}", data={"username": "olle", "password": "password123", "next": evil},
                        follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/", evil


def test_dependency_filters_suggest_and_match_from_the_start(client, session, api_key):
    import json

    make_user(session, "rita", Role.read)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": n, "purl": p, "licenses": [{"license": {"id": lic}}]} for n, p, lic in (
            ("spring-core", "pkg:maven/org.springframework/spring-core@6.1.0", "Apache-2.0"),
            ("log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "Apache-2.0"),
            ("ui-kit", "pkg:npm/%40acme/ui-kit@1.0.0", "MIT-0"),
            ("left-pad", "pkg:npm/left-pad@1.3.0", "MIT"))]}
    client.post("/api/v1/sbom?project=acme/app", content=json.dumps(bom), headers={"X-API-Key": api_key})
    login(client, "rita")
    got = client.get("/packages/suggest", params={"field": "path", "q": "org.a"}).json()
    assert [s["value"] for s in got] == ["org.apache", "org.apache.logging", "org.apache.logging.log4j",
                                         "org.apache.logging.log4j/log4j-core"]
    assert got[0]["label"] == "1 package"
    assert [s["value"] for s in client.get("/packages/suggest?field=path&q=@ACME").json()] == ["@acme", "@acme/ui-kit"]
    assert client.get("/packages/suggest", params={"field": "license", "q": "mit"}).json() == [
        {"value": "MIT", "label": "1 package"}, {"value": "MIT-0", "label": "1 package"}]
    assert client.get("/packages/suggest?field=other&q=x").status_code == 400

    page = client.get("/packages?license=apache").text  # from the start, any case
    assert "/spring-core<" in page and "/log4j-core<" in page and ">left-pad<" not in page
    page = client.get("/packages?license=mit").text
    assert ">left-pad<" in page and "/ui-kit<" in page
    page = client.get("/packages?license=MIT").text  # a whole id, as on the Licences page: only itself
    assert ">left-pad<" in page and "/ui-kit<" not in page
    assert "/ui-kit<" in client.get("/packages?path=@acme/").text

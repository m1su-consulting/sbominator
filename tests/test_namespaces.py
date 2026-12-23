
import pytest
from sqlalchemy import select

from sbominator.models import KeyScope, Package, Role
from sbominator.security import create_api_key
from sbominator.services.namespaces import covers, normalise_prefix
from tests.conftest import fixture, login, make_user


def H(k):
    return {"X-API-Key": k}


@pytest.mark.parametrize("t,raw,norm", [
    ("maven", "org.springframework", "org.springframework"),
    ("maven", "pkg:maven/org.springframework.", "org.springframework"),
    ("npm", "pkg:npm/%40Angular", "@angular"),
    ("golang", "github.com/Foo/", "github.com/foo"),
])
def test_normalise_prefix(t, raw, norm):
    assert normalise_prefix(t, raw) == norm


def test_covers_whole_segments_only():
    assert covers("org.springframework", "maven", "org.springframework")
    assert covers("org.springframework", "maven", "org.springframework.boot")
    assert not covers("org.springframework", "maven", "org.springframeworkx")
    assert not covers("org.spring", "maven", "org.springframework")
    assert covers("org", "maven", "org.apache.commons")


def _owner(client, session):
    make_user(session, "olle", Role.security)
    return login(client, "olle")


def test_namespace_block_applies_to_known_and_unknown(client, session, api_key):
    client.post("/api/v1/sbom?project=java/app", content=fixture("maven.json"), headers=H(api_key))
    csrf = _owner(client, session)
    r = client.post("/tree/rule", data={"csrf": csrf, "type": "maven", "path": "org.springframework",
                                        "action": "blocked", "note": "use the platform BOM"})
    assert "Blocked everything under org.springframework" in r.text

    body = client.post("/api/v1/check", content=fixture("maven.json"), headers=H(api_key)).json()
    by = {d["package"].split("/", 1)[1]: d for d in body["dependencies"]}
    assert by["org.springframework/spring-core"]["status"] == "blocked"
    assert by["org.springframework.boot/spring-boot"]["reason"] == "namespace org.springframework blocked"
    assert by["org.springframework.boot/spring-boot"]["note"] == "use the platform BOM"
    assert not by["org.springframework/spring-core"]["new"]  # decided via namespace
    assert by["io.springfox/springfox-core"]["status"] == "unverified"  # not a segment match
    assert by["org.apache.commons/commons-lang3"]["new"]

    # a package never seen before under the namespace is blocked too
    r = client.get("/api/v1/lookup", params={"purl": "pkg:maven/org.springframework.security/spring-security-core@6.2.0"},
                   headers=H(api_key)).json()
    assert r["status"] == "blocked" and r["first_seen"]


def test_most_specific_and_package_decision_win(client, session, api_key):
    client.post("/api/v1/sbom?project=java/app", content=fixture("maven.json"), headers=H(api_key))
    csrf = _owner(client, session)
    client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org.springframework", "action": "blocked"})
    client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org.springframework.boot", "action": "allowed"})
    core = session.scalars(select(Package).where(Package.name == "spring-core")).one()
    lookup = lambda p: client.get("/api/v1/lookup", params={"purl": p}, headers=H(api_key)).json()  # noqa: E731
    assert lookup("pkg:maven/org.springframework.boot/spring-boot@3.2.0")["status"] == "allowed"
    assert lookup("pkg:maven/org.springframework/spring-core@6.1.0")["status"] == "blocked"
    client.post(f"/packages/{core.id}", data={"csrf": csrf, "action": "allowed", "note": "needed"})
    assert lookup("pkg:maven/org.springframework/spring-core@6.1.0")["status"] == "allowed"


def test_tree_pages_and_counts(client, session, api_key):
    client.post("/api/v1/sbom?project=java/app", content=fixture("maven.json"), headers=H(api_key))
    csrf = _owner(client, session)
    top = client.get("/tree").text
    assert 'href="/tree?type=maven"' in top
    maven = client.get("/tree?type=maven").text
    assert ">org<" in maven and ">io<" in maven
    org = client.get("/tree?type=maven&path=org").text
    assert ">springframework<" in org and ">apache<" in org
    client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org.springframework", "action": "blocked"})
    boot = client.get("/tree?type=maven&path=org.springframework.boot").text
    assert "inherits" in boot and "spring-boot-starter-web" in boot and "namespace org.springframework" in boot
    page = client.get("/tree?type=maven&path=org.springframework").text
    assert "3 packages · 0 new · 3 blocked" in page
    assert "Remove rule" in page
    assert 'name="path" value="org.springframework"' in page
    r = client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org.springframework", "action": "remove"})
    assert "Removed rule" in r.text
    # new filter on the packages page respects namespace rules
    client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org.apache", "action": "allowed"})
    new_only = client.get("/packages?new=1").text
    assert "commons-lang3" not in new_only and "spring-core" in new_only


def test_reporter_cannot_set_rules(client, session, api_key):
    make_user(session, "rita", Role.read)
    csrf = login(client, "rita")
    r = client.post("/tree/rule", data={"csrf": csrf, "note": "test", "type": "maven", "path": "org", "action": "blocked"})
    assert r.status_code == 403


def test_namespaces_in_export_import(client, session, api_key):
    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    doc = {"namespaces": [{"type": "maven", "prefix": "org.springframework", "status": "blocked", "note": "x"}]}
    assert client.post("/api/v1/policy?reason=test", json=doc, headers=H(admin)).json()["namespace_rules"] == 1
    exported = client.get("/api/v1/policy", headers=H(api_key)).json()
    assert exported["namespaces"] == [{"type": "maven", "prefix": "org.springframework", "status": "blocked", "note": "x"}]
    assert client.post("/api/v1/policy?reason=test", json=exported, headers=H(admin)).json()["namespace_rules"] == 0
    body = client.post("/api/v1/check", content=fixture("maven.json"), headers=H(api_key)).json()
    assert body["verdict"] == "blocked" and body["blocked"] == 3

from sqlalchemy import select

from sbominator.models import KeyScope, Origin, Package, Role
from sbominator.security import create_api_key
from tests.conftest import fixture, login, make_user


def H(k):
    return {"X-API-Key": k}


def test_mark_namespace_in_house(client, session, api_key):
    client.post("/api/v1/sbom?project=java/app", content=fixture("maven.json"), headers=H(api_key))
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    r = client.post("/tree/internal", data={"csrf": csrf, "type": "maven", "path": "org.apache", "internal": "1"})
    assert "org.apache is in-house; 2 package(s) updated" in r.text
    origins = {p.name: p.origin for p in session.scalars(select(Package))}
    assert origins["log4j-core"] == Origin.internal and origins["spring-core"] == Origin.third_party
    assert "in-house" in client.get("/tree?type=maven&path=org").text
    sub = client.get("/tree?type=maven&path=org.apache.commons").text
    assert "via" in sub and "Mark org.apache.commons" not in sub

    # unseen packages under it are in-house from the start
    r = client.get("/api/v1/lookup", params={"purl": "pkg:maven/org.apache.kafka/kafka-clients@3.7.0"},
                   headers=H(api_key)).json()
    assert r["origin"] == "internal"

    r = client.post("/tree/internal", data={"csrf": csrf, "type": "maven", "path": "org.apache", "internal": "0"})
    assert "no longer in-house; 2 package(s) updated" in r.text
    session.expire_all()
    assert session.scalars(select(Package).where(Package.name == "log4j-core")).one().origin == Origin.third_party


def test_in_house_in_export_import(client, session, api_key):
    client.post("/api/v1/sbom?project=java/app", content=fixture("maven.json"), headers=H(api_key))
    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    doc = {"internal_namespaces": [{"type": "maven", "prefix": "org.springframework"}]}
    assert client.post("/api/v1/policy?reason=test", json=doc, headers=H(admin)).json()["internal_namespaces"] == 1
    exported = client.get("/api/v1/policy", headers=H(api_key)).json()
    assert exported["internal_namespaces"] == [{"type": "maven", "prefix": "org.springframework"}]
    assert client.post("/api/v1/policy?reason=test", json=exported, headers=H(admin)).json()["internal_namespaces"] == 0
    session.expire_all()
    assert session.scalars(select(Package).where(Package.name == "spring-boot")).one().origin == Origin.internal

import json

from sqlalchemy import select

from sbominator.models import KeyScope, Package, Role, Status
from sbominator.security import create_api_key
from tests.conftest import fixture, login, make_user


def H(k):
    return {"X-API-Key": k}


def test_lookup_and_list(client, session, api_key):
    client.post("/api/v1/sbom?project=p", content=fixture("cyclonedx.json"), headers=H(api_key))
    r = client.get("/api/v1/lookup", params={"purl": "pkg:npm/lodash@4.17.21"}, headers=H(api_key))
    assert r.status_code == 200 and r.json()["status"] == "unverified" and r.json()["new"] is True
    r = client.get("/api/v1/lookup", params={"purl": "pkg:npm/never-seen@1.0"}, headers=H(api_key)).json()
    assert r["first_seen"] is True
    assert session.scalars(select(Package).where(Package.key == "pkg:npm/never-seen")).first() is None
    assert client.get("/api/v1/lookup", params={"purl": "garbage"}, headers=H(api_key)).status_code == 422

    body = client.get("/api/v1/packages", params={"q": "npm", "new": "true", "limit": 2}, headers=H(api_key)).json()
    assert body["total"] == 4 and len(body["packages"]) == 2


def test_export_import_roundtrip(client, session, api_key):
    client.post("/api/v1/sbom?project=p", content=fixture("cyclonedx.json"), headers=H(api_key))
    assert client.get("/api/v1/policy", headers=H(api_key)).json()["packages"] == []

    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    doc = {"format": "sbominator-policy", "version": 1, "packages": [
        {"package": "pkg:npm/lodash", "status": "blocked", "note": "use native"},
        {"package": "pkg:pypi/Django_Rest", "status": "allowed",
         "versions": [{"version": "1.0", "status": "blocked", "note": "CVE"}]},
    ]}
    # submit-scoped key cannot import
    assert client.post("/api/v1/policy?reason=test", json=doc, headers=H(api_key)).status_code == 403
    dry = client.post("/api/v1/policy?dry_run=true&reason=test", json=doc, headers=H(admin)).json()
    assert dry == {"created": 1, "updated": 1, "unchanged": 0, "version_rules": 1, "range_rules": 0, "namespace_rules": 0, "internal_namespaces": 0, "license_rules": 0, "vulnerability_exceptions": 0, "dry_run": True}
    assert session.scalars(select(Package).where(Package.key == "pkg:pypi/django-rest")).first() is None
    assert client.post("/api/v1/policy?reason=test", json=doc, headers=H(admin)).json()["created"] == 1

    exported = client.get("/api/v1/policy", headers=H(api_key)).json()
    keys = {p["package"]: p for p in exported["packages"]}
    assert keys["pkg:npm/lodash"]["status"] == "blocked"
    assert keys["pkg:pypi/django-rest"]["versions"] == [{"version": "1.0", "status": "blocked", "note": "CVE"}]

    body = client.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=H(api_key)).json()
    assert body["verdict"] == "blocked"
    # re-importing the export changes nothing
    r = client.post("/api/v1/policy?reason=test", json=exported, headers=H(admin)).json()
    assert r["created"] == 0 and r["updated"] == 0


def test_import_rejects_versioned_package(client, session):
    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    doc = {"packages": [{"package": "pkg:npm/lodash@1.0", "status": "blocked"}]}
    assert client.post("/api/v1/policy?reason=test", json=doc, headers=H(admin)).status_code == 422


def test_ui_import(client, session):
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    doc = json.dumps({"packages": [{"package": "pkg:npm/left-pad", "status": "blocked"}]}).encode()
    r = client.post("/admin/policy", data={"csrf": csrf, "note": "test"}, files={"file": ("p.json", doc)})
    assert "Imported: created 1" in r.text
    pkg = session.scalars(select(Package).where(Package.key == "pkg:npm/left-pad")).one()
    assert pkg.status == Status.blocked and pkg.reviewed_by_id is not None
    r = client.post("/admin/policy", data={"csrf": csrf, "note": "test"}, files={"file": ("p.json", b"{nope")})
    assert "Import failed" in r.text

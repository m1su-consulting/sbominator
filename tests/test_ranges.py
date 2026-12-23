import pytest
from sqlalchemy import select

from sbominator.models import KeyScope, Package, Role
from sbominator.security import create_api_key
from sbominator.services.ranges import RangeError, matches, normalise_spec, validate
from tests.conftest import fixture, login, make_user


@pytest.mark.parametrize("spec,norm", [
    ("<2.17.1", "<2.17.1"),
    (">= 2.0.0, < 2.17.1", ">=2.0.0|<2.17.1"),
    ("vers:maven/>=2.0.0|<2.17.1", ">=2.0.0|<2.17.1"),
])
def test_normalise(spec, norm):
    assert normalise_spec(spec) == norm


@pytest.mark.parametrize("ptype,spec,version,hit", [
    ("maven", ">=2.0.0|<2.17.1", "2.14.1", True),
    ("maven", ">=2.0.0|<2.17.1", "2.17.1", False),
    ("maven", "<2.17.1", "2.0-beta9", True),
    ("npm", "<4.17.21", "4.17.20", True),
    ("npm", "<4.17.21", "4.17.21", False),
    ("pypi", "<2.0", "1.11.29", True),  # numeric, not lexical: 1.11 < 2.0
    ("pypi", ">=1.0", "not-a-version!!", False),
    ("npm", "<1.0", "", False),
])
def test_matches(ptype, spec, version, hit):
    assert matches(ptype, normalise_spec(spec), version) is hit


def test_invalid_range():
    with pytest.raises(RangeError):
        validate("npm", "")
    with pytest.raises(RangeError):
        validate("npm", "~~nonsense")


def _setup(client, session, api_key):
    client.post("/api/v1/sbom?project=acme/app", content=fixture("spdx.json"), headers={"X-API-Key": api_key})
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    pkg = session.scalars(select(Package).where(Package.name == "log4j-core")).one()
    return csrf, pkg


def test_range_blocks_via_ui_and_api(client, session, api_key):
    csrf, pkg = _setup(client, session, api_key)
    r = client.post(f"/packages/{pkg.id}/ranges",
                    data={"csrf": csrf, "spec": ">=2.0.0, <2.17.1", "status": "blocked", "note": "Log4Shell"})
    assert r.status_code == 200 and "Range &gt;=2.0.0|&lt;2.17.1: blocked" in r.text

    body = client.post("/api/v1/check", content=fixture("spdx.json"), headers={"X-API-Key": api_key}).json()
    dep = next(d for d in body["dependencies"] if "log4j" in d["purl"])
    assert body["verdict"] == "blocked"
    assert dep["status"] == "blocked" and dep["reason"] == "range >=2.0.0|<2.17.1 blocked" and dep["note"] == "Log4Shell"
    fixed = client.get("/api/v1/lookup", params={"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"},
                       headers={"X-API-Key": api_key}).json()
    assert fixed["status"] == "unverified"  # outside the range, nobody has decided

    page = client.get("/projects/1").text
    assert "range &gt;=2.0.0 and &lt;2.17.1" in page
    assert "1 blocked" in client.get("/").text
    assert "Log4Shell" in client.get(f"/packages/{pkg.id}").text


def test_exact_version_rule_beats_range(client, session, api_key):
    csrf, pkg = _setup(client, session, api_key)
    client.post(f"/packages/{pkg.id}/ranges", data={"csrf": csrf, "note": "test", "spec": "<3", "status": "blocked"})
    ver = pkg.versions[0]
    client.post(f"/versions/{ver.id}", data={"csrf": csrf, "override": "allowed", "note": "patched build"})
    body = client.post("/api/v1/check", content=fixture("spdx.json"), headers={"X-API-Key": api_key}).json()
    assert body["verdict"] == "allowed"


def test_invalid_range_in_ui_and_delete(client, session, api_key):
    csrf, pkg = _setup(client, session, api_key)
    assert "Invalid range" in client.post(f"/packages/{pkg.id}/ranges",
                                          data={"csrf": csrf, "note": "test", "spec": "~~x", "status": "blocked"}).text
    client.post(f"/packages/{pkg.id}/ranges", data={"csrf": csrf, "note": "test", "spec": "<3", "status": "blocked"})
    session.expire_all()
    rule = session.get(Package, pkg.id).range_rules[0]
    assert "Removed range" in client.post(f"/ranges/{rule.id}/delete", data={"csrf": csrf, "note": "test"}).text


def test_ranges_in_export_import(client, session, api_key):
    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    doc = {"packages": [{"package": "pkg:maven/org.apache.logging.log4j/log4j-core", "status": "allowed",
                         "ranges": [{"range": ">= 2.0.0, <2.17.1", "status": "blocked", "note": "Log4Shell"}]}]}
    r = client.post("/api/v1/policy?reason=test", json=doc, headers={"X-API-Key": admin}).json()
    assert r["range_rules"] == 1
    exported = client.get("/api/v1/policy", headers={"X-API-Key": api_key}).json()
    assert exported["packages"][0]["ranges"] == [{"range": ">=2.0.0|<2.17.1", "status": "blocked", "note": "Log4Shell"}]
    assert client.post("/api/v1/policy?reason=test", json=exported, headers={"X-API-Key": admin}).json()["range_rules"] == 0
    bad = {"packages": [{"package": "pkg:npm/x", "status": "allowed", "ranges": [{"range": "~~", "status": "blocked"}]}]}
    assert client.post("/api/v1/policy?reason=test", json=bad, headers={"X-API-Key": admin}).status_code == 422
    body = client.post("/api/v1/check", content=fixture("spdx.json"), headers={"X-API-Key": api_key}).json()
    assert body["verdict"] == "blocked"

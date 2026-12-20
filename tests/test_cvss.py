"""CVSS base score and vector of vulnerabilities, from OSV.dev and from an offline OSV database."""

import json
from datetime import datetime, timezone

from sqlalchemy import select

from sbominator.models import PackageVersion, Role, Vulnerability
from sbominator.services import osv, osv_local
from sbominator.services.osv import cvss_of
from tests.conftest import login, make_user
from tests.test_osv import LODASH, osv_on  # noqa: F401  (fixture)
from tests.test_osv_local import ANGULAR, local, make_zip  # noqa: F401  (fixture)

BOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "lodash", "purl": "pkg:npm/lodash@4.17.20"}]})
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def test_cvss_of_picks_the_newest_version():
    assert cvss_of(LODASH) == (7.2, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
    both = {"severity": [{"type": "CVSS_V3", "score": V31}, {"type": "CVSS_V4", "score": V40}]}
    score, vector = cvss_of(both)
    assert vector == V40 and 9.0 <= score <= 10.0
    assert cvss_of({"severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}]})[0] == 10.0
    assert cvss_of({"severity": [{"type": "CVSS_V3", "score": "garbage"}]}) == (None, None)
    assert cvss_of({}) == (None, None)


def test_cvss_from_osv_api_shown_in_api_and_ui(client, session, api_key, osv_on):  # noqa: F811
    h = {"X-API-Key": api_key}
    client.post("/api/v1/sbom?project=web", content=BOM, headers=h)
    session.expire_all()
    v = session.get(Vulnerability, LODASH["id"])
    assert v.cvss_score == 7.2 and v.cvss_vector.startswith("CVSS:3.1/") and v.cvss_version == "3.1"

    body = client.post("/api/v1/check", content=BOM, headers=h).json()
    lodash = next(d for d in body["dependencies"] if "lodash" in d["purl"])
    assert lodash["vulnerabilities"][0]["cvss_score"] == 7.2
    assert lodash["vulnerabilities"][0]["cvss_vector"] == LODASH["severity"][0]["score"]

    make_user(session, "olle", Role.security)
    login(client, "olle")
    assert '<b class="cvss">7.2</b>' in client.get("/projects/1").text


def test_records_fetched_before_cvss_are_fetched_again(client, session, api_key, osv_on):  # noqa: F811
    h = {"X-API-Key": api_key}
    client.post("/api/v1/sbom?project=web", content=BOM, headers=h)
    v = session.get(Vulnerability, LODASH["id"])
    v.cvss_score = v.cvss_vector = None
    v.fetched_at = datetime(1970, 1, 1, tzinfo=timezone.utc)  # what migration 0011 does
    session.commit()
    osv_on.clear()
    osv.scan(session, force=True)
    assert f"/v1/vulns/{LODASH['id']}" in osv_on
    session.expire_all()
    assert session.get(Vulnerability, LODASH["id"]).cvss_score == 7.2

    osv_on.clear()
    osv.scan(session, force=True)  # fresh now: not fetched again
    assert f"/v1/vulns/{LODASH['id']}" not in osv_on


def test_cvss_from_offline_import(session, local):  # noqa: F811
    doc = {**ANGULAR, "severity": [{"type": "CVSS_V3", "score": V31}]}
    osv_local.import_records(session, osv_local.read_zip(make_zip(doc)), "t.zip")
    assert session.get(Vulnerability, ANGULAR["id"]).cvss_score == 10.0
    osv_local.import_records(session, [{**doc, "severity": []}])  # a newer copy replaces it
    session.expire_all()
    assert session.get(Vulnerability, ANGULAR["id"]).cvss_score is None
    assert session.scalars(select(PackageVersion)).all() == []


def test_block_on_cvss_is_off_by_default_and_can_be_turned_on(client, session, api_key, osv_on, monkeypatch):  # noqa: F811
    from sbominator.config import Settings, get_settings

    h = {"X-API-Key": api_key}
    client.post("/api/v1/sbom?project=web", content=BOM, headers=h)
    body = client.post("/api/v1/check", content=BOM, headers=h).json()
    assert body["verdict"] == "allowed"  # reported only

    monkeypatch.setattr(get_settings(), "block_on_cvss", 7.0)
    body = client.post("/api/v1/check", content=BOM, headers=h).json()
    assert body["verdict"] == "blocked"
    assert body["dependencies"][0]["reason"] == f"vulnerable: {LODASH['id']} (HIGH, CVSS 7.2)"

    monkeypatch.setattr(get_settings(), "block_on_cvss", 9.0)
    assert client.post("/api/v1/check", content=BOM, headers=h).json()["verdict"] == "allowed"

    make_user(session, "olle", Role.security)
    login(client, "olle")
    assert "CVSS 9.0 or higher" in client.get("/admin").text

    import pytest
    with pytest.raises(RuntimeError, match="BLOCK_ON_CVSS"):
        Settings(secret_key="x" * 40, block_on_cvss=11).validate_for_startup()

import json

import httpx
import pytest
from sqlalchemy import select

from sbominator.config import get_settings
from sbominator.models import PackageVersion, Role, Vulnerability
from sbominator.services import osv
from sbominator.services.osv import severity_of
from tests.conftest import fixture, login, make_user

LOG4SHELL = {
    "id": "GHSA-jfh8-c2jp-5v3q", "summary": "Remote code injection in Log4j",
    "aliases": ["CVE-2021-44228"], "published": "2021-12-10T00:40:56Z", "modified": "2024-03-01T00:00:00Z",
    "database_specific": {"severity": "CRITICAL"},
}
LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm", "summary": "Command Injection in lodash", "aliases": ["CVE-2021-23337"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
}
DB = {
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": [LOG4SHELL],
    "pkg:npm/lodash@4.17.20": [LODASH],
}


def _transport(calls):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": v["id"]} for v in DB.get(q["package"]["purl"], [])]} for q in queries]})
        vid = request.url.path.rsplit("/", 1)[1]
        doc = next((v for vs in DB.values() for v in vs if v["id"] == vid), None)
        return httpx.Response(200, json=doc) if doc else httpx.Response(404)
    return httpx.MockTransport(handler)


@pytest.fixture
def osv_on(monkeypatch):
    calls: list[str] = []
    settings = get_settings()
    monkeypatch.setattr(settings, "osv_enabled", True)
    monkeypatch.setattr(settings, "block_on_severity", "")
    orig = osv.OsvClient.__init__
    monkeypatch.setattr(osv.OsvClient, "__init__",
                        lambda self, base_url=None, transport=None: orig(self, "https://osv.test", _transport(calls)))
    return calls


def test_severity_from_label_and_cvss():
    assert severity_of(LOG4SHELL) == "CRITICAL"
    assert severity_of(LODASH) == "HIGH"
    assert severity_of({"database_specific": {"severity": "MEDIUM"}}) == "MODERATE"
    assert severity_of({"severity": [{"type": "CVSS_V3", "score": "garbage"}]}) == "UNKNOWN"
    assert severity_of({}) == "UNKNOWN"


def test_background_scan_after_submit_and_report(client, session, api_key, osv_on):
    h = {"X-API-Key": api_key}
    client.post("/api/v1/sbom?project=java/app", content=fixture("spdx.json"), headers=h)
    assert "/v1/querybatch" in osv_on  # ran as a background task
    v = session.scalars(select(Vulnerability)).one()
    assert v.id == "GHSA-jfh8-c2jp-5v3q" and v.severity == "CRITICAL" and v.aliases == ["CVE-2021-44228"]

    body = client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()
    log4j = next(d for d in body["dependencies"] if "log4j" in d["purl"])
    assert log4j["status"] == "unverified"  # reporting only by default
    assert log4j["vulnerabilities"][0]["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert log4j["vulnerabilities"][0]["url"] == "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
    zlib = next(d for d in body["dependencies"] if "zlib" in d["purl"])
    assert zlib["vulnerabilities"] == []

    # cached: a second submission does not query again
    osv_on.clear()
    client.post("/api/v1/sbom?project=java/app", content=fixture("spdx.json"), headers=h)
    assert osv_on == []


def test_block_on_severity_and_override(client, session, api_key, osv_on, monkeypatch):
    monkeypatch.setattr(get_settings(), "block_on_severity", "critical")
    h = {"X-API-Key": api_key}
    r = client.post("/api/v1/sbom?project=java/app&wait_for_vulnerabilities=true",
                    content=fixture("spdx.json"), headers=h).json()
    assert r["verdict"] == "blocked" and r["blocked"] == 1
    log4j = next(d for d in r["dependencies"] if "log4j" in d["purl"])
    assert log4j["reason"] == "vulnerable: GHSA-jfh8-c2jp-5v3q (CRITICAL)"
    assert log4j["note"] == "Remote code injection in Log4j"
    assert log4j["first_seen"] is True

    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    assert "GHSA-jfh8-c2jp-5v3q" in client.get("/").text
    assert "Only vulnerable" in client.get("/projects/1?vulnerable=1").text
    ver = session.scalars(select(PackageVersion).where(PackageVersion.version == "2.14.1")).one()
    page = client.get(f"/packages/{ver.package_id}").text
    assert "vulnerable: GHSA-jfh8-c2jp-5v3q (CRITICAL)" in page
    # an owner accepts the risk for this exact version
    client.post(f"/versions/{ver.id}", data={"csrf": csrf, "override": "allowed", "note": "mitigated by WAF"})
    assert client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()["verdict"] == "allowed"

    monkeypatch.setattr(get_settings(), "block_on_severity", "high")
    assert "HIGH" in client.get("/admin").text


def test_cli_scan_and_network_error(session, api_key, client, osv_on, monkeypatch, capsys):
    from sbominator.cli import main

    client.post("/api/v1/sbom?project=web", content=fixture("cyclonedx.json"), headers={"X-API-Key": api_key})
    assert main(["scan-vulns", "--all"]) == 0
    assert "Checked 4 version(s), 0 vulnerable" in capsys.readouterr().out  # generic purl is skipped

    def boom(self, purls):
        raise httpx.ConnectError("offline")
    monkeypatch.setattr(osv.OsvClient, "query", boom)
    assert main(["scan-vulns", "--all"]) == 1
    assert "offline" in capsys.readouterr().err


def test_invalid_threshold_refuses_start():
    from sbominator.config import Settings
    with pytest.raises(RuntimeError):
        Settings(secret_key="x" * 40, block_on_severity="severe").validate_for_startup()


def test_full_scan_goes_a_batch_at_a_time(session, api_key, client, osv_on, monkeypatch):
    client.post("/api/v1/sbom?project=web", content=fixture("cyclonedx.json"), headers={"X-API-Key": api_key})
    monkeypatch.setattr(osv, "SCAN_BATCH", 2)
    osv_on.clear()
    stats = osv.scan(session, force=True)
    assert stats["checked"] == 4 and stats["error"] is None
    assert osv_on.count("/v1/querybatch") == 2  # 4 versions with an OSV purl, 2 per batch
    unchecked = session.scalars(select(PackageVersion).where(PackageVersion.vulns_checked_at.is_(None))).all()
    assert [v.package.purl_type for v in unchecked] == ["generic"]  # no purl OSV knows
    osv_on.clear()
    assert osv.scan(session)["checked"] == 0 and osv_on == []  # nothing due any more


def test_accept_one_vulnerability_for_a_package(client, session, api_key, osv_on, monkeypatch):
    from datetime import date, timedelta

    from sbominator.models import KeyScope, VersionVulnerability, VulnerabilityException
    from sbominator.security import create_api_key

    monkeypatch.setattr(get_settings(), "block_on_severity", "critical")
    h = {"X-API-Key": api_key}
    client.post("/api/v1/sbom?project=java/app&wait_for_vulnerabilities=true", content=fixture("spdx.json"), headers=h)
    ver = session.scalars(select(PackageVersion).where(PackageVersion.version == "2.14.1")).one()
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    url = f"/packages/{ver.package_id}/exceptions"

    # a reason is required, and only a vulnerability the package has can be accepted
    page = client.post(url, data={"csrf": csrf, "vulnerability": "GHSA-jfh8-c2jp-5v3q", "note": " "}).text
    assert "Give a reason" in page
    page = client.post(url, data={"csrf": csrf, "vulnerability": "CVE-1999-0001", "note": "x"}).text
    assert "isn&#39;t a known vulnerability" in page
    assert session.scalars(select(VulnerabilityException)).all() == []

    # accepted by its CVE alias, for this version only
    page = client.post(url, data={"csrf": csrf, "vulnerability": "cve-2021-44228", "version": "2.14.1",
                                  "note": "JNDI lookups are disabled (SEC-42)"}).text
    assert "Accepted GHSA-jfh8-c2jp-5v3q for org.apache.logging.log4j/log4j-core 2.14.1" in page
    assert "JNDI lookups are disabled (SEC-42)" in page and "sev sev-CRITICAL accepted" in page
    r = client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()
    log4j = next(d for d in r["dependencies"] if "log4j" in d["purl"])
    assert r["verdict"] == "allowed" and log4j["status"] != "blocked"
    assert log4j["vulnerabilities"][0]["accepted"] == {"reason": "JNDI lookups are disabled (SEC-42)",
                                                       "expires_on": None, "version": "2.14.1"}

    # another vulnerability in the same version still blocks
    session.add(Vulnerability(id="GHSA-xxxx-yyyy-zzzz", summary="Another one", severity="CRITICAL", aliases=[]))
    session.flush()
    session.add(VersionVulnerability(version_id=ver.id, vulnerability_id="GHSA-xxxx-yyyy-zzzz"))
    session.commit()
    r = client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()
    assert r["verdict"] == "blocked"
    assert next(d for d in r["dependencies"] if "log4j" in d["purl"])["reason"].startswith("vulnerable: GHSA-xxxx")
    session.query(VersionVulnerability).filter_by(vulnerability_id="GHSA-xxxx-yyyy-zzzz").delete()
    session.commit()

    # it blocks again the day after the end date
    e = session.scalars(select(VulnerabilityException)).one()
    e.expires_on = date.today() - timedelta(days=1)
    session.commit()
    assert client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()["verdict"] == "blocked"
    assert "expired" in client.get(f"/packages/{ver.package_id}").text
    page = client.post(url, data={"csrf": csrf, "vulnerability": "GHSA-jfh8-c2jp-5v3q", "version": "2.14.1",
                                  "note": "renewed", "expires_on": (date.today() + timedelta(days=30)).isoformat()}).text
    assert "until " in page
    assert client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()["verdict"] == "allowed"

    # in the export, and an import of the same is a no-op
    _, admin = create_api_key(session, "admin", None, KeyScope.admin)
    exported = client.get("/api/v1/policy", headers=h).json()
    rule = next(p for p in exported["packages"] if "log4j-core" in p["package"])
    assert rule["exceptions"] == [{"vulnerability": "GHSA-jfh8-c2jp-5v3q", "version": "2.14.1", "reason": "renewed",
                                   "expires_on": (date.today() + timedelta(days=30)).isoformat()}]
    assert client.post("/api/v1/policy", json=exported, headers={"X-API-Key": admin}).status_code == 422
    r = client.post("/api/v1/policy?reason=restore", json=exported, headers={"X-API-Key": admin}).json()
    assert r["vulnerability_exceptions"] == 0

    # removing it needs a reason too, and all of it is in the History with the reasons
    session.expire_all()
    e = session.scalars(select(VulnerabilityException)).one()
    assert "Give a reason" in client.post(f"/exceptions/{e.id}/delete", data={"csrf": csrf}).text
    assert "blocks again" in client.post(f"/exceptions/{e.id}/delete", data={"csrf": csrf, "note": "fixed upstream"}).text
    assert client.post("/api/v1/check", content=fixture("spdx.json"), headers=h).json()["verdict"] == "blocked"
    history = client.get("/audit").text
    for words in ("vulnerability accepted", "JNDI lookups are disabled (SEC-42)", "renewed",
                  "vulnerability exception removed", "fixed upstream"):
        assert words in history, words

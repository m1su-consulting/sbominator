"""Nobody has decided: the dependency passes (verdict allowed) but its status is unverified, not allowed."""

import json

from sqlalchemy import select

from sbominator.models import Package, Role
from tests.conftest import login, make_user

BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"},
    {"type": "library", "name": "lodash", "purl": "pkg:npm/lodash@4.17.21"},
]}
H = lambda key: {"X-API-Key": key}  # noqa: E731


def test_unverified_until_someone_allows(client, session, api_key):
    body = client.post("/api/v1/check", content=json.dumps(BOM), headers=H(api_key)).json()
    assert body["verdict"] == "allowed" and body["blocked"] == 0
    assert {d["status"] for d in body["dependencies"]} == {"unverified"}

    client.post("/api/v1/sbom?project=acme/web&wait_for_vulnerabilities=true", content=json.dumps(BOM),
                headers=H(api_key))
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    lodash = session.scalar(select(Package).where(Package.name == "lodash"))
    client.post(f"/packages/{lodash.id}", data={"csrf": csrf, "action": "allowed", "note": "reviewed"})

    body = client.post("/api/v1/check", content=json.dumps(BOM), headers=H(api_key)).json()
    by = {d["package"]: d["status"] for d in body["dependencies"]}
    assert by == {"pkg:npm/left-pad": "unverified", "pkg:npm/lodash": "allowed"}
    assert body["verdict"] == "allowed"

    listed = client.get("/api/v1/packages", params={"status": "unverified"}, headers=H(api_key)).json()
    assert [p["package"] for p in listed["packages"]] == ["pkg:npm/left-pad"]
    assert listed["packages"][0]["status"] == "unverified"
    allowed = client.get("/api/v1/packages", params={"status": "allowed"}, headers=H(api_key)).json()
    assert [p["package"] for p in allowed["packages"]] == ["pkg:npm/lodash"]

    page = client.get("/packages?status=unverified").text
    assert ">left-pad<" in page and ">lodash<" not in page and "b-unverified" in page
    assert ">lodash<" in client.get("/packages?status=allowed").text
    assert "b-unverified" in client.get("/projects/1").text


def test_status_filter_follows_the_most_specific_namespace_rule(client, session, api_key):
    from datetime import datetime, timezone

    from sbominator.models import NamespaceRule, Status

    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "purl": f"pkg:maven/{g}/{n}@1.0"} for g, n in
        (("org.foo", "x"), ("org.springframework", "core"), ("org.springframework.boot", "boot"),
         ("org.springframework", "web"), ("com.other", "y"))]}
    client.post("/api/v1/sbom?project=acme/api&wait_for_vulnerabilities=true", content=json.dumps(bom),
                headers=H(api_key))
    session.add_all([NamespaceRule(purl_type="maven", prefix="org", status=Status.blocked),
                     NamespaceRule(purl_type="maven", prefix="org.springframework", status=Status.allowed)])
    web = session.scalar(select(Package).where(Package.name == "web"))
    web.status, web.reviewed_at = Status.blocked, datetime.now(timezone.utc)
    session.commit()

    def listed(status):
        body = client.get("/api/v1/packages", params={"status": status}, headers=H(api_key)).json()
        assert body["total"] == len(body["packages"])
        return {p["package"].rsplit("/", 1)[1]: p["status"] for p in body["packages"]}

    assert listed("blocked") == {"x": "blocked", "web": "blocked"}
    assert listed("allowed") == {"core": "allowed", "boot": "allowed"}
    assert listed("unverified") == {"y": "unverified"}

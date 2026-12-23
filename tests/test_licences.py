"""Licences and the licence policy (FR-60 to FR-66, ADR 0011)."""

import json

import pytest
from sqlalchemy import select

from sbominator.config import get_settings
from sbominator.models import LicenseRule, NotificationEvent, NotificationRule, Package, PackageVersion, Role, Status, User
from sbominator.services import licenses, notify
from sbominator.services.sbom import parse_sbom
from tests.conftest import login, make_user


def H(key):
    return {"Authorization": f"Bearer {key}"}


def cdx(*components) -> bytes:
    """A CycloneDX SBOM; each component is (purl, licences) where licences is a list of CycloneDX licence entries."""
    comps = []
    for purl, lic in components:
        c = {"type": "library", "name": purl.rsplit("/", 1)[-1].split("@")[0], "purl": purl}
        if lic is not None:
            c["licenses"] = lic
        comps.append(c)
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}).encode()


def lid(i):
    return [{"license": {"id": i}}]


def expr(e):
    return [{"expression": e}]


def name(n):
    return [{"license": {"name": n}}]


@pytest.fixture
def policy_on(monkeypatch):
    monkeypatch.setattr(get_settings(), "licence_policy", True)


def approve(session, licence, project="", approved=True):
    session.add(LicenseRule(license=licence, project_prefix=project, approved=approved))
    session.commit()


def verdicts(body):
    return {d["package"].rsplit("/", 1)[-1]: (d["status"], d["reason"], d["license"]) for d in body["dependencies"]}


# ------------------------------------------------------------------ FR-60: reading licences
def test_licences_read_from_cyclonedx_and_spdx():
    parsed = parse_sbom(cdx(("pkg:npm/a@1", lid("mit")), ("pkg:npm/b@1", expr("Apache-2.0 OR mit")),
                            ("pkg:npm/c@1", name("Apache License, Version 2.0")), ("pkg:npm/d@1", None),
                            ("pkg:npm/e@1", name("Our own licence, see website")),
                            ("pkg:npm/f@1", lid("MIT") + lid("BSD-3-Clause"))))
    got = {d.name: d.license for d in parsed.dependencies}
    assert got == {"a": "MIT", "b": "Apache-2.0 OR MIT", "c": "Apache-2.0", "d": "", "e": "unknown",
                   "f": "MIT AND BSD-3-Clause"}

    xml = b"""<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"><components>
      <component type="library"><name>x</name><version>1</version><purl>pkg:npm/x@1</purl>
        <licenses><license><id>ISC</id></license></licenses></component>
      <component type="library"><name>y</name><version>1</version><purl>pkg:npm/y@1</purl>
        <licenses><expression>GPL-2.0-only WITH Classpath-exception-2.0</expression></licenses></component>
    </components></bom>"""
    assert {d.name: d.license for d in parse_sbom(xml).dependencies} == {
        "x": "ISC", "y": "GPL-2.0-only WITH Classpath-exception-2.0"}

    spdx = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x", "packages": [
        {"SPDXID": "SPDXRef-1", "name": "p", "versionInfo": "1", "licenseConcluded": "MIT",
         "licenseDeclared": "GPL-3.0-only",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/p@1"}]},
        {"SPDXID": "SPDXRef-2", "name": "q", "versionInfo": "1", "licenseConcluded": "NOASSERTION",
         "licenseDeclared": "apache-2.0",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/q@1"}]},
        {"SPDXID": "SPDXRef-3", "name": "r", "versionInfo": "1", "licenseConcluded": "NOASSERTION",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/r@1"}]}]}
    got = {d.name: d.license for d in parse_sbom(json.dumps(spdx).encode()).dependencies}
    assert got["p"] == "MIT" and got["q"] == "Apache-2.0" and got["r"] in ("", "unknown")


def test_licence_ids_and_rule_names():
    assert licenses.ids("(MIT OR Apache-2.0) AND GPL-2.0-only WITH Classpath-exception-2.0") == [
        "MIT", "Apache-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"]
    assert licenses.ids("") == ["unknown"]
    assert licenses.one_licence("apache-2.0") == "Apache-2.0"
    for bad in ("MIT OR ISC", "", "some words"):
        with pytest.raises(ValueError):
            licenses.one_licence(bad)


# ------------------------------------------------------------------ FR-61 to FR-64: the policy
def test_licence_policy_off_changes_nothing(client, api_key):
    r = client.post("/api/v1/check", content=cdx(("pkg:npm/gpl@1", lid("GPL-3.0-only"))), headers=H(api_key))
    assert r.json()["verdict"] == "allowed"
    status, reason, licence = verdicts(r.json())["gpl"]
    assert status == "unverified" and "licence" not in reason and licence == "GPL-3.0-only"


def test_unapproved_licence_blocks_and_reason_names_it(client, session, api_key, policy_on):
    approve(session, "MIT")
    body = client.post("/api/v1/check", content=cdx(("pkg:npm/ok@1", lid("MIT")), ("pkg:npm/gpl@1", lid("GPL-3.0-only"))),
                       headers=H(api_key)).json()
    assert body["verdict"] == "blocked"
    v = verdicts(body)
    assert v["ok"][0] == "unverified" and "licence" not in v["ok"][1]
    assert v["gpl"] == ("blocked", "licence not approved: GPL-3.0-only", "GPL-3.0-only")


def test_each_licence_in_an_or_expression_must_be_approved(client, session, api_key, policy_on):
    approve(session, "MIT")
    sbom = cdx(("pkg:npm/dual@1", expr("MIT OR GPL-3.0-only")))
    assert verdicts(client.post("/api/v1/check", content=sbom, headers=H(api_key)).json())["dual"][1] == \
        "licence not approved: GPL-3.0-only"
    approve(session, "GPL-3.0-only")
    assert client.post("/api/v1/check", content=sbom, headers=H(api_key)).json()["verdict"] == "allowed"


def test_allowed_package_with_unapproved_licence_is_blocked(client, session, api_key, policy_on):
    client.post("/api/v1/sbom?project=acme/app", content=cdx(("pkg:npm/lib@1.0.0", lid("MIT"))), headers=H(api_key))
    pkg = session.scalars(select(Package)).one()
    pkg.status = Status.allowed
    ver = session.scalars(select(PackageVersion)).one()
    ver.status_override = Status.allowed
    session.commit()
    body = client.post("/api/v1/check", content=cdx(("pkg:npm/lib@1.0.0", lid("MIT"))), headers=H(api_key)).json()
    assert verdicts(body)["lib"][:2] == ("blocked", "licence not approved: MIT")


def test_a_blocked_dependency_keeps_its_own_reason(client, session, api_key, policy_on):
    client.post("/api/v1/sbom?project=acme/app", content=cdx(("pkg:npm/bad@1", lid("MIT"))), headers=H(api_key))
    pkg = session.scalars(select(Package)).one()
    pkg.status, pkg.note = Status.blocked, "malware"
    session.commit()
    body = client.post("/api/v1/check", content=cdx(("pkg:npm/bad@1", lid("MIT"))), headers=H(api_key)).json()
    status, reason, _ = verdicts(body)["bad"]
    assert status == "blocked" and "licence" not in reason


def test_missing_licence_is_unknown(client, session, api_key, policy_on):
    body = client.post("/api/v1/sbom?project=acme/app", content=cdx(("pkg:npm/bare@1", None)), headers=H(api_key)).json()
    assert verdicts(body)["bare"] == ("blocked", "licence not approved: unknown", "unknown")
    assert session.scalars(select(PackageVersion)).one().license == "unknown"


def test_unknown_licence_can_be_approved_per_project(client, session, api_key, policy_on):
    approve(session, "unknown", project="acme/legacy")
    sbom = cdx(("pkg:npm/bare@1", None))
    assert client.post("/api/v1/sbom?project=acme/legacy/app", content=sbom, headers=H(api_key)).json()["verdict"] == "allowed"
    assert client.post("/api/v1/sbom?project=acme/new", content=sbom, headers=H(api_key)).json()["verdict"] == "blocked"


def test_most_specific_licence_rule_wins(client, session, api_key, policy_on):
    approve(session, "LGPL-2.1-only")
    approve(session, "LGPL-2.1-only", project="acme/firmware", approved=False)
    approve(session, "LGPL-2.1-only", project="acme/firmware/tools")
    sbom = cdx(("pkg:npm/l@1", lid("LGPL-2.1-only")))

    def verdict(project):
        return client.post(f"/api/v1/sbom?project={project}", content=sbom, headers=H(api_key)).json()["verdict"]

    assert verdict("acme/web") == "allowed"
    assert verdict("acme/firmware") == "blocked"
    assert verdict("acme/firmware/boot") == "blocked"
    assert verdict("acme/firmware/tools/x") == "allowed"
    assert verdict("acme/firmwareX") == "allowed"  # a path prefix is whole segments


def test_check_with_project_uses_its_licence_rules(client, session, api_key, policy_on):
    approve(session, "EPL-2.0", project="acme/java")
    sbom = cdx(("pkg:maven/org.x/y@1", lid("EPL-2.0")))
    assert client.post("/api/v1/check", content=sbom, headers=H(api_key)).json()["verdict"] == "blocked"
    body = client.post("/api/v1/check?project=/acme/java/svc/", content=sbom, headers=H(api_key)).json()
    assert body["verdict"] == "allowed" and body["project"] == "acme/java/svc"
    assert client.post("/api/v1/check?project=//", content=sbom, headers=H(api_key)).status_code == 422


def test_queued_sbom_keeps_the_licence(client, session, api_key, policy_on, monkeypatch):
    from sbominator.services import ingest

    monkeypatch.setattr(get_settings(), "ingest", "queue")
    approve(session, "MIT", project="acme")
    r = client.post("/api/v1/sbom?project=acme/q", content=cdx(("pkg:npm/m@1", lid("MIT"))), headers=H(api_key))
    assert r.json()["verdict"] == "allowed"
    assert ingest.process_one(session)
    assert session.scalars(select(PackageVersion)).one().license == "MIT"
    # a job queued by an older version has five fields per dependency and no licence
    old = ingest.from_payload({"format": "cyclonedx", "spec_version": "1.5",
                               "dependencies": [["pkg:npm/m", "npm", "", "m", "1"]]})
    assert old.dependencies[0].license == ""


# ------------------------------------------------------------------ storage and where licences are used
def test_known_licence_is_not_overwritten_by_unknown(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/k@1", lid("MIT"))), headers=H(api_key))
    client.post("/api/v1/sbom?project=b", content=cdx(("pkg:npm/k@1", None)), headers=H(api_key))
    ver = session.scalars(select(PackageVersion)).one()
    session.refresh(ver)
    assert (ver.license, ver.license_ids) == ("MIT", ["MIT"])
    client.post("/api/v1/sbom?project=c", content=cdx(("pkg:npm/k@1", lid("Apache-2.0"))), headers=H(api_key))
    session.refresh(ver)
    assert ver.license == "Apache-2.0"


def test_licence_overview_counts_packages_and_projects(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/one@1", lid("MIT")), ("pkg:npm/two@1", expr("MIT OR ISC"))),
                headers=H(api_key))
    client.post("/api/v1/sbom?project=b", content=cdx(("pkg:npm/one@2", lid("MIT")), ("pkg:npm/three@1", None)),
                headers=H(api_key))
    approve(session, "MIT")
    body = client.get("/api/v1/licenses", headers=H(api_key)).json()
    use = {u["license"]: u for u in body["licenses"]}
    assert (use["MIT"]["packages"], use["MIT"]["projects"], use["MIT"]["approved"]) == (2, 2, True)
    assert (use["ISC"]["packages"], use["ISC"]["projects"], use["ISC"]["approved"]) == (1, 1, False)
    assert use["unknown"]["projects"] == 1
    assert body["policy"] is False
    assert body["blocked_projects"] == {"a": ["ISC"], "b": ["unknown"]}  # FR-65: what turning it on would block


def test_projects_using_a_licence(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/g@1", lid("GPL-3.0-only"))), headers=H(api_key))
    client.post("/api/v1/sbom?project=b", content=cdx(("pkg:npm/h@1", expr("MIT OR GPL-3.0-only"))), headers=H(api_key))
    client.post("/api/v1/sbom?project=c", content=cdx(("pkg:npm/i@1", lid("MIT"))), headers=H(api_key))
    got = client.get("/api/v1/licenses/GPL-3.0-only/projects", headers=H(api_key)).json()
    assert [p["project"] for p in got] == ["a", "b"]
    assert got[1]["dependencies"] == [{"purl": "pkg:npm/h@1", "license": "MIT OR GPL-3.0-only"}]
    # a project that stops using it drops out
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/i@1", lid("MIT"))), headers=H(api_key))
    assert [p["project"] for p in client.get("/api/v1/licenses/GPL-3.0-only/projects", headers=H(api_key)).json()] == ["b"]


def test_filter_dependencies_by_licence(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/g@1", lid("GPL-3.0-only")), ("pkg:npm/m@1", lid("MIT"))),
                headers=H(api_key))
    make_user(session, "rita", Role.read)
    login(client, "rita")
    page = client.get("/packages?license=GPL-3.0-only").text
    assert "/packages/1" in page and "/packages/2" not in page
    assert 'href="/licenses/MIT"' in client.get("/packages").text


def test_history_shows_when_a_licence_appeared(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/m@1", lid("MIT"))), headers=H(api_key))
    client.post("/api/v1/sbom?project=a", content=cdx(("pkg:npm/m@1", lid("MIT")), ("pkg:npm/g@1", lid("GPL-3.0-only"))),
                headers=H(api_key))
    subs = client.get("/api/v1/submissions?project=a", headers=H(api_key)).json()["submissions"]
    latest = client.get(f"/api/v1/submissions/{subs[0]['id']}", headers=H(api_key)).json()
    assert {d["purl"]: d["license"] for d in latest["dependencies"]}["pkg:npm/g@1"] == "GPL-3.0-only"
    assert latest["changes"]["new_licenses"] == ["GPL-3.0-only"]
    make_user(session, "rita", Role.read)
    login(client, "rita")
    page = client.get(f"/projects/1/submissions/{subs[0]['id']}").text
    assert "New licences in this project" in page and "GPL-3.0-only" in page


# ------------------------------------------------------------------ the Licences page and rules
def test_licences_page_and_rules_need_the_license_role(client, session, api_key):
    client.post("/api/v1/sbom?project=acme/a", content=cdx(("pkg:npm/g@1", lid("GPL-3.0-only"))), headers=H(api_key))
    make_user(session, "sam", Role.security, admin=False)
    csrf = login(client, "sam")
    page = client.get("/licenses").text
    assert "GPL-3.0-only" in page and "Would be blocked" in page and "Approve a licence" not in page
    assert client.post("/licenses/rules", data={"csrf": csrf, "note": "test", "licence": "MIT", "action": "approve"}).status_code == 403

    client.post("/logout", data={"csrf": csrf})
    make_user(session, "lena", Role.license, admin=False)
    csrf = login(client, "lena")
    assert "Approve a licence" in client.get("/licenses").text
    r = client.post("/licenses/rules", data={"csrf": csrf, "licence": "gpl-3.0-only", "project": "/acme/",
                                             "action": "approve", "note": "LEGAL-12"})
    assert "Approved: GPL-3.0-only for acme" in r.text
    rule = session.scalars(select(LicenseRule)).one()
    assert (rule.license, rule.project_prefix, rule.approved, rule.note) == ("GPL-3.0-only", "acme", True, "LEGAL-12")
    client.post("/licenses/rules", data={"csrf": csrf, "note": "test", "licence": "GPL-3.0-only", "project": "acme", "action": "revoke"})
    session.refresh(rule)
    assert rule.approved is False and session.scalars(select(LicenseRule)).all() == [rule]
    bad = client.post("/licenses/rules", data={"csrf": csrf, "note": "test", "licence": "MIT OR ISC", "action": "approve"})
    assert "Give one licence" in bad.text
    detail = client.get("/licenses/GPL-3.0-only").text
    assert "acme/a" in detail and "pkg:npm/g" not in detail or "g@1" in detail
    client.post(f"/licenses/rules/{rule.id}/delete", data={"csrf": csrf, "note": "test"})
    assert session.scalars(select(LicenseRule)).all() == []
    assert client.get("/licenses/No-Such-1.0").status_code == 404


def test_policy_export_and_import_include_licence_rules(client, session):
    from sbominator.services.policy import PolicyDocument, export_policy, import_policy

    approve(session, "MIT")
    approve(session, "GPL-3.0-only", project="acme/x", approved=False)
    doc = export_policy(session).model_dump(mode="json")
    assert doc["licenses"] == [{"license": "GPL-3.0-only", "project": "acme/x", "approved": False, "note": ""},
                               {"license": "MIT", "project": "", "approved": True, "note": ""}]
    session.query(LicenseRule).delete()
    session.commit()
    doc["licenses"].append({"license": "isc", "project": "/b/"})
    stats = import_policy(session, PolicyDocument.model_validate(doc), actor=None, reason="test")
    assert stats["license_rules"] == 3
    got = {(r.license, r.project_prefix, r.approved) for r in session.scalars(select(LicenseRule))}
    assert got == {("MIT", "", True), ("GPL-3.0-only", "acme/x", False), ("ISC", "b", True)}
    with pytest.raises(ValueError):
        PolicyDocument.model_validate({"licenses": [{"license": "MIT OR ISC"}]})


# ------------------------------------------------------------------ FR-40, FR-42: licence news to the license role
def test_licence_news_goes_to_the_license_role(client, session, api_key, policy_on):
    approve(session, "MIT")
    client.post("/api/v1/sbom?project=acme/a", content=cdx(("pkg:npm/m@1", lid("MIT"))), headers=H(api_key))
    assert session.scalars(select(NotificationEvent).where(NotificationEvent.kind == "license_not_approved")).all() == []
    client.post("/api/v1/sbom?project=acme/a", content=cdx(("pkg:npm/m@1", lid("MIT")), ("pkg:npm/g@1", lid("GPL-3.0-only"))),
                headers=H(api_key))
    client.post("/api/v1/sbom?project=acme/a", content=cdx(("pkg:npm/g@1", lid("GPL-3.0-only"))), headers=H(api_key))
    ev = session.scalars(select(NotificationEvent).where(NotificationEvent.kind == "license_not_approved")).all()
    assert len(ev) == 1 and ev[0].payload["licenses"] == ["GPL-3.0-only"] and ev[0].project_path == "acme/a"
    assert "GPL-3.0-only" in notify.describe(ev[0])

    lena = make_user(session, "lena", Role.license, admin=False)
    sam = make_user(session, "sam", Role.security, admin=False)
    rita = make_user(session, "rita", Role.read)
    assert notify.personal_kinds(lena) == notify.LICENSE_KINDS
    assert notify.personal_kinds(sam) == notify.SECURITY_KINDS
    assert notify.personal_kinds(rita) == []
    all_kinds = list(notify.KINDS)
    for u in (lena, sam):
        session.add(NotificationRule(name=u.username, channel="email", user_id=u.id, kinds=all_kinds))
    session.commit()
    rules = {r.user.username: r for r in session.scalars(select(NotificationRule))}
    assert notify.matches(rules["lena"], ev[0]) and not notify.matches(rules["sam"], ev[0])


def test_licence_decisions_are_notified(client, session):
    make_user(session, "lena", Role.license, admin=False)
    csrf = login(client, "lena")
    client.post("/licenses/rules", data={"csrf": csrf, "note": "test", "licence": "MIT", "action": "approve"})
    ev = session.scalars(select(NotificationEvent).where(NotificationEvent.kind == "license_decision")).one()
    assert ev.payload["action"] == "license_rule_approved"
    assert "MIT" in notify.describe(ev) and "all projects" in notify.describe(ev)


def test_license_role_turns_on_email_for_licence_news(client, session):
    make_user(session, "lena", Role.license, admin=False)
    csrf = login(client, "lena")
    page = client.get("/account").text
    assert "Email notifications" in page and "Licence approvals" in page and "New dependencies" not in page
    r = client.post("/account/notifications", data={"csrf": csrf, "enabled": "1", "email": "lena@example.com",
                                                     "kinds": ["new_dependencies"]})
    assert "Pick at least one kind" in r.text and session.scalars(select(NotificationRule)).first() is None
    client.post("/account/notifications", data={"csrf": csrf, "enabled": "1", "email": "lena@example.com",
                                                "kinds": ["license_decision"]})
    rule = session.scalars(select(NotificationRule)).one()
    assert rule.kinds == ["license_decision"] and session.get(User, rule.user_id).email == "lena@example.com"

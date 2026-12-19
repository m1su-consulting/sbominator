"""The Dependencies list shows the status that applies (namespace rules included), and the Rules page."""

import json

from sqlalchemy import select

from sbominator.models import AuditEvent, NamespaceRule, Package, Role, Status
from tests.conftest import login, make_user

BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "group": "ch.qos.logback", "name": "logback-classic",
     "purl": "pkg:maven/ch.qos.logback/logback-classic@1.2.11"},
    {"type": "library", "group": "ch.qos.logback", "name": "logback-core",
     "purl": "pkg:maven/ch.qos.logback/logback-core@1.2.11"},
    {"type": "library", "group": "org.slf4j", "name": "slf4j-api", "purl": "pkg:maven/org.slf4j/slf4j-api@2.0.9"},
    {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"},
]}


def _seed(client, api_key):
    r = client.post("/api/v1/sbom?project=acme/java&wait_for_vulnerabilities=true", content=json.dumps(BOM),
                    headers={"X-API-Key": api_key})
    assert r.status_code == 200


def test_namespace_block_shows_on_every_package_under_it(client, session, api_key):
    make_user(session, "olle", Role.owner)
    _seed(client, api_key)
    csrf = login(client, "olle")
    r = client.post("/rules", data={"csrf": csrf, "type": "maven", "scope": "namespace", "value": "ch",
                                    "action": "blocked", "note": "not on our list"})
    assert "Blocked everything under maven ch (2 packages" in r.text
    page = client.get("/packages?status=blocked").text
    assert ">logback-classic<" in page and ">logback-core<" in page and "slf4j-api" not in page
    assert "via ch" in page
    # the type is a column of its own and the name has no pkg:maven/ in front
    assert "pkg:maven/" not in client.get("/packages?type=maven").text
    assert "ch.qos.logback" in page
    # the package page agrees
    pkg = session.scalars(select(Package).where(Package.name == "logback-core")).one()
    assert 'b-blocked">blocked<' in client.get(f"/packages/{pkg.id}").text
    # and so does the CI verdict
    verdict = client.post("/api/v1/check", content=json.dumps(BOM), headers={"X-API-Key": api_key}).json()
    assert verdict["verdict"] == "blocked" and verdict["blocked"] == 2


def test_live_filter_returns_only_the_results(client, session, api_key):
    make_user(session, "rita", Role.reporter)
    _seed(client, api_key)
    login(client, "rita")
    part = client.get("/packages?q=slf4j", headers={"X-Partial": "1"}).text
    assert "<html" not in part and "logback" not in part
    assert "org.slf4j/slf4j-api" in part  # a namespace with one package is not folded


def test_block_a_package_before_it_is_seen_and_remove_rules(client, session, api_key):
    make_user(session, "olle", Role.owner)
    csrf = login(client, "olle")
    r = client.post("/rules", data={"csrf": csrf, "type": "npm", "scope": "package", "value": "event-stream",
                                    "action": "blocked", "note": "compromised"})
    assert "Blocked npm event-stream" in r.text
    pkg = session.scalars(select(Package).where(Package.key == "pkg:npm/event-stream")).one()
    assert pkg.status == Status.blocked and pkg.reviewed_at is not None
    assert "event-stream" in client.get("/rules").text
    assert "without a version" in client.post("/rules", data={
        "csrf": csrf, "type": "npm", "scope": "package", "value": "lodash@4.17.21", "action": "blocked"}).text
    client.post("/rules", data={"csrf": csrf, "type": "npm", "scope": "namespace", "value": "@acme", "action": "allowed"})
    rule = session.scalars(select(NamespaceRule).where(NamespaceRule.prefix == "@acme")).one()
    client.post(f"/rules/namespace/{rule.id}/delete", data={"csrf": csrf})
    client.post(f"/rules/package/{pkg.id}/reset", data={"csrf": csrf})
    session.expire_all()
    assert session.scalars(select(NamespaceRule)).first() is None
    assert session.get(Package, pkg.id).reviewed_at is None
    actions = {e.action for e in session.scalars(select(AuditEvent))}
    assert {"namespace_removed", "package_decision_removed", "package_blocked"} <= actions


def test_reporters_see_rules_but_cannot_change_them(client, session, api_key):
    make_user(session, "rita", Role.reporter)
    csrf = login(client, "rita")
    page = client.get("/rules").text
    assert "Namespace rules" in page and "Block or allow" not in page
    r = client.post("/rules", data={"csrf": csrf, "type": "npm", "scope": "package", "value": "x", "action": "blocked"})
    assert r.status_code == 403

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
    make_user(session, "olle", Role.security)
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
    make_user(session, "rita", Role.read)
    _seed(client, api_key)
    login(client, "rita")
    part = client.get("/packages?q=slf4j", headers={"X-Partial": "1"}).text
    assert "<html" not in part and "logback" not in part
    assert "org.slf4j/slf4j-api" in part  # a namespace with one package is not folded


def test_block_a_package_before_it_is_seen_and_remove_rules(client, session, api_key):
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    r = client.post("/rules", data={"csrf": csrf, "type": "npm", "scope": "package", "value": "event-stream",
                                    "action": "blocked", "note": "compromised"})
    assert "Blocked npm event-stream" in r.text
    pkg = session.scalars(select(Package).where(Package.key == "pkg:npm/event-stream")).one()
    assert pkg.status == Status.blocked and pkg.reviewed_at is not None
    assert "event-stream" in client.get("/rules").text
    client.post("/rules", data={"csrf": csrf, "note": "test", "type": "npm", "scope": "namespace", "value": "@acme", "action": "allowed"})
    rule = session.scalars(select(NamespaceRule).where(NamespaceRule.prefix == "@acme")).one()
    client.post(f"/rules/namespace/{rule.id}/delete", data={"csrf": csrf, "note": "test"})
    client.post(f"/rules/package/{pkg.id}/reset", data={"csrf": csrf, "note": "test"})
    session.expire_all()
    assert session.scalars(select(NamespaceRule)).first() is None
    assert session.get(Package, pkg.id).reviewed_at is None
    actions = {e.action for e in session.scalars(select(AuditEvent))}
    assert {"namespace_removed", "package_decision_removed", "package_blocked"} <= actions


def test_reporters_see_rules_but_cannot_change_them(client, session, api_key):
    make_user(session, "rita", Role.read)
    csrf = login(client, "rita")
    page = client.get("/rules").text
    assert "Namespace rules" in page and "Block or allow" not in page
    r = client.post("/rules", data={"csrf": csrf, "note": "test", "type": "npm", "scope": "package", "value": "x", "action": "blocked"})
    assert r.status_code == 403


def test_version_ranges_from_the_rules_page(client, session, api_key):
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    r = client.post("/rules", data={"csrf": csrf, "type": "maven", "scope": "package",
                                    "value": "org.apache.logging.log4j/log4j-core", "versions": "<2.17.1",
                                    "action": "blocked", "note": "Log4Shell"})
    assert "versions &lt;2.17.1" in r.text or "versions <2.17.1" in r.text
    pkg = session.scalars(select(Package).where(Package.name == "log4j-core")).one()
    assert pkg.reviewed_at is None and pkg.status == Status.allowed  # the package itself stays undecided
    # a bare version means exactly that version; a version in the purl works too
    client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "package",
                                "value": "org.apache.logging.log4j/log4j-core", "versions": "2.17.1",
                                "action": "allowed"})
    client.post("/rules", data={"csrf": csrf, "note": "test", "type": "npm", "scope": "package", "value": "lodash@4.17.20",
                                "action": "blocked"})
    assert "comparator" in client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "package",
                                                       "value": "a/b", "versions": "<<1", "action": "blocked"}).text
    session.expire_all()
    specs = {r.spec for p in session.scalars(select(Package)) for r in p.range_rules}
    assert specs == {"<2.17.1", "=2.17.1", "=4.17.20"}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "name": "log4j-core"},
        {"type": "library", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "name": "log4j-core"}]}
    deps = client.post("/api/v1/check", content=json.dumps(bom), headers={"X-API-Key": api_key}).json()["dependencies"]
    assert [d["status"] for d in deps] == ["blocked", "allowed"]
    page = client.get("/rules").text
    assert "&lt;2.17.1" in page and "Log4Shell" in page
    rule = next(r for p in session.scalars(select(Package)) for r in p.range_rules if r.spec == "<2.17.1")
    r = client.post(f"/ranges/{rule.id}/delete?return_to=/rules", data={"csrf": csrf, "note": "test"}, follow_redirects=False)
    assert r.headers["location"].startswith("/rules")


def test_rules_form_suggests_what_is_in_the_database(client, session, api_key):
    _seed(client, api_key)
    client.post("/api/v1/sbom?project=acme/web", headers={"X-API-Key": api_key}, content=json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"type": "library", "name": "ui-kit", "purl": "pkg:npm/%40acme/ui-kit@1.0.0"}]}))
    make_user(session, "olle", Role.security)
    login(client, "olle")

    def suggest(type_, scope, q):
        r = client.get("/rules/suggest", params={"type": type_, "scope": scope, "q": q})
        assert r.status_code == 200
        return r.json()

    ns_ = suggest("maven", "namespace", "qos")
    assert [s["value"] for s in ns_] == ["ch.qos", "ch.qos.logback"]
    assert ns_[0]["label"] == "2 packages"
    assert [s["value"] for s in suggest("maven", "package", "LOGBACK")] == [
        "ch.qos.logback/logback-core", "ch.qos.logback/logback-classic"]
    assert [s["value"] for s in suggest("maven", "package", "core")] == ["ch.qos.logback/logback-core"]
    assert [s["value"] for s in suggest("npm", "namespace", "@ac")] == ["@acme"]
    assert [s["value"] for s in suggest("npm", "package", "pad")] == ["left-pad"]
    assert suggest("npm", "package", "logback") == []  # only the chosen type
    assert suggest("maven", "package", "%") == []  # LIKE wildcards are plain text
    assert suggest("maven", "package", "") == []


def test_only_owners_get_rule_suggestions(client, session, api_key):
    _seed(client, api_key)
    make_user(session, "rita", Role.read)
    login(client, "rita")
    assert client.get("/rules/suggest", params={"type": "maven", "q": "qos"}).status_code == 403


def test_block_a_namespace_from_dependencies_and_let_some_versions_of_one_package_in(client, session, api_key):
    """Block or allow… on the list opens the Rules form filled in, and comes back to the list when done."""
    import html
    import re
    from urllib.parse import parse_qs, urlparse

    make_user(session, "olle", Role.security)
    _seed(client, api_key)
    csrf = login(client, "olle")
    page = client.get("/packages?path=ch.qos").text
    links = [html.unescape(x) for x in re.findall(r'href="(/rules\?[^"]+)"', page)]
    ns_link = next(x for x in links if "scope=namespace" in x)
    q = parse_qs(urlparse(ns_link).query)
    assert q["type"] == ["maven"] and q["value"] == ["ch.qos.logback"] and q["back_to"] == ["/packages?path=ch.qos"]
    form = client.get(ns_link).text
    assert 'value="ch.qos.logback"' in form and 'name="back_to" value="/packages?path=ch.qos"' in form

    r = client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "namespace", "value": "ch.qos.logback",
                                    "action": "blocked", "back_to": "/packages?path=ch.qos"}, follow_redirects=False)
    assert r.headers["location"] == "/packages?path=ch.qos"
    assert "Blocked everything under maven ch.qos.logback" in client.get(r.headers["location"]).text

    # let logback-classic 1.2.11 and newer in; logback-core stays blocked by the namespace
    pkg_link = next(x for x in re.findall(r'href="(/rules\?[^"]+)"', client.get("/packages?path=ch.qos").text)
                    if "logback-classic" in x and "versions" in html.unescape(x))
    assert parse_qs(urlparse(html.unescape(pkg_link)).query)["versions"] == [">=1.2.11"]
    r = client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "package",
                                    "value": "ch.qos.logback/logback-classic", "versions": ">=1.2.11",
                                    "action": "allowed", "back_to": "/packages?path=ch.qos"}, follow_redirects=False)
    assert r.headers["location"] == "/packages?path=ch.qos"
    verdict = client.post("/api/v1/check", content=json.dumps(BOM), headers={"X-API-Key": api_key}).json()
    blocked = " ".join(d["package"] for d in verdict["dependencies"] if d["status"] == "blocked")
    assert "logback-core" in blocked and "logback-classic" not in blocked

    # a mistake keeps the form filled in
    r = client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "package",
                                    "value": "ch.qos.logback/logback-core", "versions": "~~1",
                                    "action": "allowed", "back_to": "/packages?path=ch.qos"}, follow_redirects=False)
    assert r.headers["location"].startswith("/rules?") and "back_to=%2Fpackages" in r.headers["location"]
    # a link to another site is not followed
    assert client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "namespace", "value": "org.slf4j",
                                       "action": "blocked", "back_to": "//evil.example/"},
                       follow_redirects=False).headers["location"] == "/rules"
    assert 'name="back_to"' not in client.get("/rules?back_to=//evil.example/").text


def test_blocked_versions_and_rules_from_higher_up_show_on_the_list(client, session, api_key):
    from sbominator.models import PackageVersion

    make_user(session, "olle", Role.security)
    _seed(client, api_key)
    csrf = login(client, "olle")
    ver = session.scalars(select(PackageVersion).join(Package).where(Package.name == "logback-core")).one()
    client.post(f"/versions/{ver.id}", data={"csrf": csrf, "note": "test", "override": "blocked", "return_to": "/packages"})
    page = client.get("/packages?path=ch.qos").text
    # on the package and on its namespace, although the package itself is still allowed
    assert page.count('1 version blocked<') == 2 and 'title="1.2.11">1 version blocked' in page
    # a rule higher up shows on the namespace row too
    client.post("/rules", data={"csrf": csrf, "note": "test", "type": "maven", "scope": "namespace", "value": "ch",
                                "action": "blocked"})
    page = client.get("/packages?path=ch.qos").text
    assert "rule on ch<" in page and 'b-blocked">2 packages blocked<' in page
    assert "1 version blocked" not in page  # the whole package is blocked now, so its versions aren't counted
    assert '<body class="wide">' in page

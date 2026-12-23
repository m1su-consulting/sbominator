"""End-to-end test against real services: Keycloak (OIDC sign-in and group sync), Samba Active Directory (LDAP
group sync with nested groups and disabled accounts) and Nexus (OSV mirror, vulnerabilities without internet).

Start the stack first (see e2e/docker-compose.e2e.yml), wait for `setup` to finish, then:

    python e2e/run.py

It talks to SBOMinator and Keycloak over HTTP from the outside, and runs a few commands inside the
containers with `docker compose exec`. Exit code 0 means every check passed.
"""

import html
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx

APP = "http://localhost:8000"
KEYCLOAK = "http://keycloak.localhost:8080"
ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ["docker", "compose", "-f", str(ROOT / "demo/docker-compose.yml"), "-f", str(ROOT / "e2e/docker-compose.e2e.yml")]
LDAP_ENV = {
    "SBOMINATOR_GROUP_SYNC": "ldap",
    "SBOMINATOR_LDAP_URL": "ldaps://dc1.demo.example:636",
    "SBOMINATOR_LDAP_BIND_DN": "CN=svc-sbominator,OU=Service,OU=SBOM,DC=demo,DC=example",
    "SBOMINATOR_LDAP_BIND_PASSWORD": "E2e-Service-Pass-1",
    "SBOMINATOR_LDAP_USER_BASE": "OU=Users,OU=SBOM,DC=demo,DC=example",
    "SBOMINATOR_LDAP_GROUP_BASE": "OU=Groups,OU=SBOM,DC=demo,DC=example",
    "SBOMINATOR_CA_BUNDLE": "/samba-tls/ca.pem",
}
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'' if ok else '  -- ' + detail}", flush=True)
    if not ok:
        failures.append(name)


def compose_exec(service: str, *cmd: str, env: dict | None = None) -> subprocess.CompletedProcess:
    args = [*COMPOSE, "exec", "-T"]
    for k, v in (env or {}).items():
        args += ["-e", f"{k}={v}"]
    return subprocess.run([*args, service, *cmd], capture_output=True, text=True, timeout=300)


def sso_login(username: str, password: str = "demo") -> tuple[httpx.Client, httpx.Response]:
    """Signs in through Keycloak's login form, like a browser would."""
    c = httpx.Client(follow_redirects=True, timeout=30)
    page = c.get(f"{APP}/login/oidc?next=/")
    for cookie in c.cookies.jar:  # Keycloak marks its cookies Secure; browsers send them to *.localhost over HTTP
        cookie.secure = False
    m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', page.text)
    if not m:
        raise AssertionError(f"no Keycloak login form at {page.url}")
    r = c.post(html.unescape(m.group(1)), data={"username": username, "password": password, "credentialId": ""})
    return c, r


def keycloak_admin() -> httpx.Client:
    token = httpx.post(f"{KEYCLOAK}/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"}).json()
    return httpx.Client(base_url=f"{KEYCLOAK}/admin/realms/demo",
                        headers={"Authorization": f"Bearer {token['access_token']}"}, timeout=30)


def test_sso_roles() -> None:
    for user, role in (("alice", "security"), ("bob", "admin"), ("erin", "license"), ("carol", "read")):
        try:
            c, r = sso_login(user)
            badge = f'class="badge b-muted">{role}</span>'  # the roles shown next to the user's name
            check(f"SSO: {user} signs in as {role}", r.url.path == "/" and badge in r.text, f"{r.url} {r.status_code}")
        except Exception as e:  # noqa: BLE001
            check(f"SSO: {user} signs in as {role}", False, repr(e))
    c, r = sso_login("alice")
    csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    for cookie in c.cookies.jar:  # send Keycloak's session cookie, as a browser would, so the test means something
        cookie.secure = False
    out = c.post(f"{APP}/logout", data={"csrf": csrf})
    # a page that moves on to Keycloak (a redirect would be blocked by the CSP form-action rule in a browser)
    m = re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', out.text)
    if m:
        out = c.get(html.unescape(m.group(1)))
    page = c.get(f"{APP}/login/oidc?next=/")
    check("SSO: signing out also signs out of Keycloak", m is not None and "You are signed out." in out.text
          and 'id="kc-form-login"' in page.text, f"{out.url} {page.url}")
    _, r = sso_login("dave")
    check("SSO: dave (no linked group) is refused", "not in a group" in r.text, str(r.url))
    _, r = sso_login("alice", "wrong")
    check("SSO: a wrong password stays at Keycloak", "localhost:8000" not in str(r.url), str(r.url))


def test_keycloak_group_sync() -> None:
    kc = keycloak_admin()
    alice = kc.get("/users", params={"username": "alice", "exact": "true"}).json()[0]["id"]
    analysts = kc.get("/group-by-path/sbominator/security").json()["id"]
    session, r = sso_login("alice")
    check("Group sync: alice is signed in", r.url.path == "/")
    kc.delete(f"/users/{alice}/groups/{analysts}").raise_for_status()
    out = compose_exec("sbominator", "python", "-m", "sbominator.cli", "group-sync")
    check("Group sync: runs against Keycloak", out.returncode == 0 and "blocked" in out.stdout, out.stdout + out.stderr)
    r = session.get(f"{APP}/packages")
    check("Group sync: alice's open session ends when she leaves the group", r.url.path == "/login", str(r.url))
    _, r = sso_login("alice")
    check("Group sync: alice can't sign in again", "not in a group" in r.text, str(r.url))
    kc.put(f"/users/{alice}/groups/{analysts}").raise_for_status()
    compose_exec("sbominator", "python", "-m", "sbominator.cli", "group-sync")
    _, r = sso_login("alice")
    check("Group sync: alice is back after rejoining",
          r.url.path == "/" and 'class="badge b-muted">security</span>' in r.text, str(r.url))


def test_active_directory() -> None:
    end = time.monotonic() + 300
    while compose_exec("dc1", "test", "-f", "/tmp/ad-ready").returncode != 0:
        if time.monotonic() > end:
            check("AD: test users created", False, "timed out")
            return
        time.sleep(5)
    script = (
        "import json\n"
        "from sbominator.services import groupsync\n"
        "d = groupsync.Ldap()\n"
        "out = {}\n"
        "for u in ('erik', 'frida', 'gustav', 'helga', 'nobody'):\n"
        "    e = d.lookup(None, u)\n"
        "    out[u] = None if e is None else {'groups': sorted(e.groups), 'active': e.enabled}\n"
        "print(json.dumps(out))\n"
    )
    r = compose_exec("sbominator", "python", "-c", script, env=LDAP_ENV)
    try:
        found = json.loads(r.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        check("AD: LDAPS lookup works", False, r.stdout + r.stderr)
        return
    check("AD: LDAPS lookup works (certificate without AKI, CA bundle)", bool(found.get("erik")), r.stderr[-500:])
    erik, frida, gustav, helga = (found.get(k) or {} for k in ("erik", "frida", "gustav", "helga"))
    check("AD: nested group (erik in AppSec in SBOM Owners)", "SBOM Owners" in erik.get("groups", []), str(erik))
    check("AD: direct group (frida in SBOM Admins)", "SBOM Admins" in frida.get("groups", []), str(frida))
    check("AD: unrelated group only (gustav)", "SBOM Owners" not in gustav.get("groups", []), str(gustav))
    check("AD: disabled account is reported inactive (helga)", helga.get("active") is False, str(helga))
    check("AD: unknown user is not found", found.get("nobody") is None, str(found.get("nobody")))
    bad = compose_exec("sbominator", "python", "-c", script, env={**LDAP_ENV, "SBOMINATOR_LDAP_URL": "ldaps://dc1:636"})
    check("AD: a host name not on the certificate is refused",
          "mismatch" in (bad.stdout + bad.stderr).lower() or "not valid" in (bad.stdout + bad.stderr).lower(),
          bad.stdout + bad.stderr)


def test_vulnerabilities_from_nexus() -> None:
    key = compose_exec("sbominator", "python", "-m", "sbominator.cli", "create-api-key", "e2e")
    m = re.search(r"sbom_[A-Za-z0-9_-]+", key.stdout)
    if not m:
        check("API: create a key", False, key.stdout + key.stderr)
        return
    h = {"X-API-Key": m.group(0)}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "requests", "purl": "pkg:pypi/requests@2.19.0"}]}
    r = httpx.post(f"{APP}/api/v1/sbom", params={"project": "e2e/vulnerable", "wait_for_vulnerabilities": "true"},
                   headers=h, content=json.dumps(bom), timeout=60)
    check("API: an SBOM is registered and checked before answering", r.status_code == 200, r.text[:300])
    r = httpx.get(f"{APP}/api/v1/lookup", params={"purl": "pkg:pypi/requests@2.19.0"}, headers=h, timeout=30)
    vulns = r.json().get("vulnerabilities", []) if r.status_code == 200 else []
    check("Nexus: a known-vulnerable version has vulnerabilities (OSV data from Nexus, no internet)",
          len(vulns) > 0, r.text[:300])
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"}]}
    r = httpx.post(f"{APP}/api/v1/sbom", params={"project": "e2e/check"}, headers=h, content=json.dumps(bom), timeout=30)
    check("API: an SBOM gets a verdict", r.status_code == 200 and r.json().get("verdict") in ("allowed", "blocked"),
          r.text[:300])


if __name__ == "__main__":
    test_sso_roles()
    test_keycloak_group_sync()
    test_active_directory()
    test_vulnerabilities_from_nexus()
    print(f"\n{len(failures)} failed" if failures else "\nAll end-to-end checks passed")
    sys.exit(1 if failures else 0)

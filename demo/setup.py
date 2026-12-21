"""Prepares the SBOMinator demo (demo/docker-compose.yml). Safe to run again: every step skips what is done.

1. Nexus: a raw hosted repository "osv", an upload user and a read-only user, anonymous access off.
2. The OSV database for DEMO_OSV_ECOSYSTEMS is copied into Nexus (what a machine with internet would do).
3. Keycloak groups are linked to SBOMinator roles.
4. Demo projects and SBOMs are added.
5. SBOMinator imports the vulnerability data from Nexus and checks the demo versions against it.
"""

import os
import subprocess
import sys
import time

import httpx

NEXUS = "http://nexus:8081"
ADMIN = ("admin", "admin123")
REPO = f"{NEXUS}/repository/osv/"
UPLOADER = ("osv-uploader", "demo-uploader-password")
READER = ("osv-reader", "demo-reader-password")
LINKS = {"/security/analysts": "security", "/security/admins": "admin", "/legal": "license", "/developers": "read"}


def say(msg: str) -> None:
    print(f"[setup] {msg}", flush=True)


def wait_for(url: str, what: str, minutes: int = 10) -> None:
    say(f"Waiting for {what} ...")
    end = time.monotonic() + minutes * 60
    while time.monotonic() < end:
        try:
            if httpx.get(url, timeout=5).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(5)
    sys.exit(f"{what} did not start within {minutes} minutes")


def accept_eula(api: httpx.Client) -> bool:
    """Nexus Community Edition refuses uploads until its EULA is accepted; only the person running the demo can.

    Returns False when it is not accepted, so the Nexus steps are skipped."""
    r = api.get("/system/eula")
    if r.status_code == 404:  # older Nexus without an EULA
        return True
    r.raise_for_status()
    eula = r.json()
    if eula.get("accepted"):
        return True
    if os.environ.get("DEMO_ACCEPT_NEXUS_EULA", "").lower() not in ("1", "true", "yes"):
        say("Nexus Community Edition needs its End User License Agreement accepted before it stores files: "
            "https://links.sonatype.com/products/nxrm/ce-eula. Skipping the vulnerability data. If you agree, "
            "run:  DEMO_ACCEPT_NEXUS_EULA=true docker compose up -d")
        return False
    api.post("/system/eula", json={**eula, "accepted": True}).raise_for_status()
    say("Nexus: EULA accepted (DEMO_ACCEPT_NEXUS_EULA=true)")
    return True


def nexus() -> bool:
    wait_for(f"{NEXUS}/service/rest/v1/status/writable", "Nexus", minutes=20)
    api = httpx.Client(base_url=f"{NEXUS}/service/rest/v1", auth=ADMIN, timeout=30)
    if not accept_eula(api):
        return False
    if api.get("/repositories/osv").status_code == 404:
        api.post("/repositories/raw/hosted", json={
            "name": "osv", "online": True,
            "storage": {"blobStoreName": "default", "strictContentTypeValidation": False, "writePolicy": "allow"},
        }).raise_for_status()
        say("Nexus: created the raw repository 'osv'")
    privileges = {
        "osv-write": ["add", "edit", "read", "browse"],
        "osv-read": ["read", "browse"],
    }
    for role, actions in privileges.items():
        if api.get(f"/security/roles/{role}").status_code == 404:
            api.post("/security/roles", json={
                "id": role, "name": role, "privileges": [f"nx-repository-view-raw-osv-{a}" for a in actions],
            }).raise_for_status()
    for (user, password), role in ((UPLOADER, "osv-write"), (READER, "osv-read")):
        if not api.get("/security/users", params={"userId": user}).json():
            api.post("/security/users", json={
                "userId": user, "firstName": user, "lastName": "demo", "emailAddress": f"{user}@demo.example",
                "password": password, "status": "active", "roles": [role],
            }).raise_for_status()
            say(f"Nexus: created user {user}")
    api.put("/security/anonymous", json={"enabled": False, "userId": "anonymous",
                                          "realmName": "NexusAuthorizingRealm"}).raise_for_status()
    return True


def mirror() -> None:
    ecosystems = os.environ.get("DEMO_OSV_ECOSYSTEMS", "npm PyPI Maven").split()
    missing = [e for e in ecosystems
               if httpx.head(f"{REPO}{e}/all.zip", auth=READER, timeout=30).status_code != 200]
    if not missing:
        say("OSV data is already in Nexus")
        return
    say(f"Copying OSV data for {' '.join(missing)} into Nexus (needs internet, a few minutes) ...")
    env = {**os.environ, "SBOMINATOR_OSV_UPLOAD_USERNAME": UPLOADER[0], "SBOMINATOR_OSV_UPLOAD_PASSWORD": UPLOADER[1]}
    subprocess.run([sys.executable, "-m", "sbominator.cli", "osv-mirror", *missing, "--to", REPO],
                   env=env, check=True)


def links_and_demo_data() -> None:
    from sqlalchemy import func, select

    from sbominator.db import session_scope
    from sbominator.models import GroupLink, Project

    with session_scope() as session:
        for group, role in LINKS.items():
            if not session.scalar(select(GroupLink).where(GroupLink.group_name == group)):
                session.add(GroupLink(group_name=group, role=role))
                say(f"Linked the Keycloak group {group} to {role}")
        session.commit()
        has_projects = session.scalar(select(func.count()).select_from(Project))
    if not has_projects:
        say("Adding demo projects and SBOMs ...")
        subprocess.run([sys.executable, "/demo/demo_data.py"], check=True, cwd="/tmp")


def vulnerabilities() -> None:
    say("Importing vulnerability data from Nexus ...")
    subprocess.run([sys.executable, "-m", "sbominator.cli", "osv-sync"], check=True)


if __name__ == "__main__":
    with_nexus = nexus()
    if with_nexus:
        mirror()
    links_and_demo_data()
    if with_nexus:
        vulnerabilities()
    say("Done. Open http://localhost:8000 (see demo/README.md for the accounts).")

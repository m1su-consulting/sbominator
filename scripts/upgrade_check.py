"""Checks that an installation made with an older release keeps working after upgrading to this code.

Used by the "Upgrade" CI job (.github/workflows/upgrade.yml):

    <old release>  python scripts/upgrade_check.py seed   STATE.json   # users, key, decisions, SBOMs
    <this code>    alembic upgrade head
    <this code>    python scripts/upgrade_check.py verify STATE.json   # all of it still there and still works

Only public interfaces are used (the command line, the HTTP API and the sign-in form, see docs/stability.md),
so the same script works against every release since 0.1.0.
"""

import json
import os
import re
import subprocess
import sys

os.environ.setdefault("SBOMINATOR_SECRET_KEY", "upgrade-check-secret-key-0123456789abcdef")
os.environ.setdefault("SBOMINATOR_INGEST", "inline")  # register SBOMs before answering
os.environ.setdefault("SBOMINATOR_OSV_ENABLED", "false")  # no network
os.environ.setdefault("SBOMINATOR_EMBEDDED_WORKER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from sbominator.main import create_app  # noqa: E402

PROJECT = "acme/payments/api"
OWNER, OWNER_PASSWORD = "olivia", "upgrade-check-password-1"
REPORTER, REPORTER_PASSWORD = "rami", "upgrade-check-password-2"
SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "library", "name": n, "purl": p} for n, p in [
        ("lodash", "pkg:npm/lodash@4.17.20"),
        ("minimist", "pkg:npm/minimist@1.2.5"),
        ("left-pad", "pkg:npm/left-pad@1.3.0"),
        ("requests", "pkg:pypi/requests@2.31.0"),
    ]]}
POLICY = {"format": "sbominator-policy", "version": 1, "packages": [
    {"package": "pkg:npm/left-pad", "status": "blocked", "note": "unpublished once"},
    {"package": "pkg:npm/lodash", "status": "allowed",
     "versions": [{"version": "4.17.20", "status": "blocked", "note": "use 4.17.21"}]},
    {"package": "pkg:npm/minimist", "status": "allowed",
     "ranges": [{"range": "<1.2.6", "status": "blocked", "note": "CVE-2021-44906"}]},
    {"package": "pkg:pypi/requests", "status": "allowed"},
]}


def cli(*args: str) -> str:
    out = subprocess.run([sys.executable, "-m", "sbominator.cli", *args], check=True, capture_output=True, text=True)
    return out.stdout


def client() -> TestClient:
    return TestClient(create_app(), base_url="https://testserver")


def verdict(c: TestClient, key: str) -> dict:
    r = c.post(f"/api/v1/sbom?project={PROJECT}", content=json.dumps(SBOM), headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    body = r.json()
    return {"verdict": body["verdict"], "blocked": sorted(d["purl"] for d in body["dependencies"]
                                                         if d["status"] == "blocked")}


def decisions(c: TestClient, key: str) -> dict:
    r = c.get("/api/v1/policy", headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    return {p["package"]: {"status": p["status"],
                           "versions": sorted((v["version"], v["status"]) for v in p.get("versions", [])),
                           "ranges": sorted((v["range"], v["status"]) for v in p.get("ranges", []))}
            for p in r.json()["packages"] if p["package"] in {x["package"] for x in POLICY["packages"]}}


def seed(path: str) -> None:
    cli("create-user", OWNER, "--role", "owner", "--password", OWNER_PASSWORD)
    cli("create-user", REPORTER, "--role", "reporter", "--password", REPORTER_PASSWORD)
    key = re.search(r"sbom_[A-Za-z0-9_-]+", cli("create-api-key", "upgrade-check", "--scope", "admin")).group(0)
    c = client()
    r = c.post("/api/v1/policy?reason=upgrade+check", json=POLICY, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    state = {"key": key, "verdict": verdict(c, key), "decisions": decisions(c, key)}
    assert state["verdict"]["verdict"] == "blocked", state
    json.dump(state, open(path, "w"), indent=2, default=list)
    print(f"Seeded: {state['verdict']}")


def verify(path: str) -> None:
    state = json.load(open(path))
    c = client()
    # The API key from before still works, and the decisions and verdict are the same.
    now = verdict(c, state["key"])
    assert now == state["verdict"], f"verdict changed: {state['verdict']} -> {now}"
    old = {k: {f: [list(x) for x in v] if isinstance(v, list) else v for f, v in d.items()}
           for k, d in state["decisions"].items()}
    new = {k: {f: [list(x) for x in v] if isinstance(v, list) else v for f, v in d.items()}
           for k, d in decisions(c, state["key"]).items()}
    assert new == old, f"decisions changed:\n{old}\n{new}"
    # The local user can still sign in.
    r = c.post("/login", data={"username": OWNER, "password": OWNER_PASSWORD, "next": "/"}, follow_redirects=False)
    assert r.status_code in (302, 303) and r.headers["location"] == "/", (r.status_code, r.text[:300])
    page = c.get("/packages")
    assert page.status_code == 200 and "left-pad" in page.text, page.status_code  # the UI is not a stable surface
    # Everyone keeps the rights they had (FR-35): the owner still decides and administers, the reporter only looks.
    assert can(OWNER, OWNER_PASSWORD) == {"admin": True, "decide": True}
    assert can(REPORTER, REPORTER_PASSWORD) == {"admin": False, "decide": False}
    print(f"Verified: {now}, {len(new)} decisions kept, {OWNER} and {REPORTER} keep their rights")


def can(username: str, password: str) -> dict:
    """What a user may do after the upgrade, found by trying (403 means no)."""
    c = client()
    r = c.post("/login", data={"username": username, "password": password, "next": "/"}, follow_redirects=False)
    assert r.status_code in (302, 303), (username, r.status_code)
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
    decide = c.post("/packages/review", data={"csrf": csrf, "action": "allowed"}, follow_redirects=False)
    return {"admin": c.get("/admin").status_code == 200, "decide": decide.status_code != 403}


if __name__ == "__main__":
    {"seed": seed, "verify": verify}[sys.argv[1]](sys.argv[2])

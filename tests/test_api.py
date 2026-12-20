from sqlalchemy import func, select

from sbominator.models import Package, PackageVersion, Project, SbomSubmission, Status
from tests.conftest import fixture


def H(key):
    return {"Authorization": f"Bearer {key}"}


def test_requires_api_key(client):
    assert client.post("/api/v1/sbom?project=a", content=fixture("cyclonedx.json")).status_code in (401, 403)
    assert client.get("/api/v1/packages").status_code == 401
    assert client.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=H("sbom_nope")).status_code == 401


def test_check_stores_nothing(client, session, api_key):
    r = client.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=H(api_key))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == "allowed"
    assert body["total"] == 5 and body["new"] == 5 and body["project"] is None
    assert all(d["first_seen"] for d in body["dependencies"])
    assert session.scalar(select(func.count()).select_from(Package)) == 0
    assert session.scalar(select(func.count()).select_from(Project)) == 0


def test_submit_registers_new_as_allowed(client, session, api_key):
    r = client.post("/api/v1/sbom?project=/acme/payments/api/", content=fixture("cyclonedx.json"), headers=H(api_key))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["project"] == "acme/payments/api"
    assert body["verdict"] == "allowed" and body["new"] == 5
    origins = {d["package"]: d["origin"] for d in body["dependencies"]}
    assert origins["pkg:npm/%40acme/billing-lib"] == "internal"
    assert origins["pkg:npm/lodash"] == "third_party"
    assert session.scalar(select(func.count()).select_from(Package)) == 5
    assert session.scalar(select(func.count()).select_from(SbomSubmission)) == 1

    # second submission: nothing is first_seen any more, still new (unreviewed)
    body = client.post("/api/v1/sbom?project=acme/payments/api", content=fixture("cyclonedx.json"), headers=H(api_key)).json()
    assert not any(d["first_seen"] for d in body["dependencies"])
    assert body["new"] == 5
    assert session.scalar(select(func.count()).select_from(Package)) == 5


def test_blocked_package_and_version_override(client, session, api_key):
    client.post("/api/v1/sbom?project=a", content=fixture("cyclonedx.json"), headers=H(api_key))
    lodash = session.scalars(select(Package).where(Package.key == "pkg:npm/lodash")).one()
    lodash.status = Status.blocked
    lodash.reviewed_at = func.now()
    lodash.note = "use native"
    tslib_v = session.scalars(select(PackageVersion).join(Package).where(Package.key == "pkg:npm/tslib")).one()
    tslib_v.status_override = Status.blocked
    session.commit()

    body = client.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=H(api_key)).json()
    assert body["verdict"] == "blocked" and body["blocked"] == 2
    by = {d["package"]: d for d in body["dependencies"]}
    assert by["pkg:npm/lodash"]["status"] == "blocked" and not by["pkg:npm/lodash"]["new"]
    assert by["pkg:npm/lodash"]["note"] == "use native"
    assert by["pkg:npm/tslib"]["reason"] == "version blocked"
    assert body["new"] == 4


def test_multipart_upload_and_bad_input(client, api_key):
    r = client.post("/api/v1/check", files={"file": ("bom.json", fixture("spdx.json"))}, headers=H(api_key))
    assert r.status_code == 200 and r.json()["format"] == "spdx"
    assert client.post("/api/v1/check", content=b"nope", headers=H(api_key)).status_code == 422
    assert client.post("/api/v1/sbom?project=//", content=fixture("spdx.json"), headers=H(api_key)).status_code == 422


def test_project_dependencies_track_latest_submission(client, session, api_key):
    client.post("/api/v1/sbom?project=p", content=fixture("cyclonedx.json"), headers=H(api_key))
    client.post("/api/v1/sbom?project=p", content=fixture("cyclonedx.xml"), headers=H(api_key))
    from sbominator.models import ProjectDependency
    p = session.scalars(select(Project).where(Project.path == "p")).one()
    current = session.scalar(select(func.count()).select_from(ProjectDependency).where(
        ProjectDependency.project_id == p.id, ProjectDependency.last_submission_id == p.last_submission_id))
    assert current == 2

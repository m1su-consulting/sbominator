"""SBOM history: where each SBOM came from, the result per dependency at the time, and what changed."""

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from sbominator.config import get_settings
from sbominator.models import Package, Role, SbomSubmission, SubmissionDependency
from sbominator.services.evaluate import prune_history
from tests.conftest import login, make_user


def bom(*purls):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": p.rsplit("/", 1)[1].split("@")[0], "purl": p} for p in purls]})


H = lambda key: {"X-API-Key": key}  # noqa: E731
URL = "https://ci.example.com/acme/web/-/pipelines/42"


def _send(client, key, body, **params):
    r = client.post("/api/v1/sbom", params={"project": "acme/web", **params}, content=body, headers=H(key))
    assert r.status_code == 200, r.text
    return r.json()


def test_history_snapshot_meta_and_changes(client, session, api_key):
    _send(client, api_key, bom("pkg:npm/left-pad@1.3.0", "pkg:npm/lodash@4.17.20"),
          ref="main", commit="a1b2c3d4e5f6", pipeline_url=URL)
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    lodash = session.scalar(select(Package).where(Package.name == "lodash"))
    client.post(f"/packages/{lodash.id}", data={"csrf": csrf, "action": "blocked", "note": "no"})
    _send(client, api_key, bom("pkg:npm/lodash@4.17.20", "pkg:npm/tslib@2.6.2"), ref="main", commit="ffff")
    _send(client, api_key, bom("pkg:npm/left-pad@1.3.0"), ref="feature/x")

    subs = session.scalars(select(SbomSubmission).order_by(SbomSubmission.id)).all()
    first, second, other = subs
    assert (first.ref, first.commit_sha, first.pipeline_url) == ("main", "a1b2c3d4e5f6", URL)
    snap = {d.purl: d.status for d in session.scalars(
        select(SubmissionDependency).where(SubmissionDependency.submission_id == first.id))}
    assert snap == {"pkg:npm/left-pad@1.3.0": "unverified", "pkg:npm/lodash@4.17.20": "unverified"}

    listed = client.get("/api/v1/submissions", params={"project": "acme/web", "ref": "main"},
                        headers=H(api_key)).json()
    assert listed["total"] == 2 and [s["commit"] for s in listed["submissions"]] == ["ffff", "a1b2c3d4e5f6"]
    one = client.get(f"/api/v1/submissions/{second.id}", headers=H(api_key)).json()
    assert one["verdict"] == "blocked" and one["ref"] == "main"
    assert one["changes"]["previous_id"] == first.id  # same branch, not the feature branch
    assert [d["purl"] for d in one["changes"]["added"]] == ["pkg:npm/tslib@2.6.2"]
    assert [d["purl"] for d in one["changes"]["removed"]] == ["pkg:npm/left-pad@1.3.0"]
    assert one["changes"]["status_changed"] == [{"purl": "pkg:npm/lodash@4.17.20", "before": "unverified",
                                                 "now": "blocked", "reason": "package blocked"}]
    assert client.get(f"/api/v1/submissions/{other.id}", headers=H(api_key)).json()["changes"]["previous_id"] is None
    assert client.get("/api/v1/submissions", params={"project": "nope"}, headers=H(api_key)).status_code == 404

    project = client.get(f"/projects/{first.project_id}").text
    assert "feature/x" in project and f'href="{URL}"' in project
    page = client.get(f"/projects/{first.project_id}/submissions/{second.id}").text
    assert "ADDED" in page and "REMOVED" in page and "STATUS" in page and "tslib@2.6.2" in page
    assert client.get(f"/projects/{first.project_id}/submissions/{second.id}?status=blocked").text.count(
        "lodash@4.17.20") >= 1
    assert client.get(f"/projects/999/submissions/{second.id}").status_code == 404


def test_metadata_is_validated(client, api_key):
    r = client.post("/api/v1/sbom", params={"project": "acme/web", "pipeline_url": "javascript:alert(1)"},
                    content=bom("pkg:npm/a@1"), headers=H(api_key))
    assert r.status_code == 422 and "pipeline_url" in r.text
    r = client.post("/api/v1/sbom", params={"project": "acme/web", "commit": "x" * 65},
                    content=bom("pkg:npm/a@1"), headers=H(api_key))
    assert r.status_code == 422


def test_wait_for_vulnerabilities_keeps_the_final_snapshot(client, session, api_key):
    body = _send(client, api_key, bom("pkg:npm/a@1"), wait_for_vulnerabilities="true", ref="main")
    sub = session.get(SbomSubmission, body["submission_id"])
    assert sub.ref == "main"
    assert [d.status for d in session.scalars(select(SubmissionDependency))] == ["unverified"]


def test_retention_forgets_old_details_but_keeps_the_summary(client, session, api_key, monkeypatch):
    _send(client, api_key, bom("pkg:npm/a@1"))
    sub = session.scalars(select(SbomSubmission)).one()
    assert prune_history(session) == 0  # off by default: kept forever
    sub.received_at = datetime.now(timezone.utc) - timedelta(days=100)
    session.commit()
    monkeypatch.setattr(get_settings(), "history_retention_days", 90)
    assert prune_history(session) == 1
    assert session.scalars(select(SubmissionDependency)).all() == []
    assert session.scalars(select(SbomSubmission)).one().component_count == 1


def test_queued_sbom_keeps_its_metadata(client, session, api_key, monkeypatch):
    from sbominator.services import ingest

    monkeypatch.setattr(get_settings(), "ingest", "queue")
    body = _send(client, api_key, bom("pkg:npm/a@1"), ref="v1.2.0", commit="abc", pipeline_url=URL)
    assert body["job_id"]
    assert ingest.drain(session) == 1
    sub = session.scalars(select(SbomSubmission)).one()
    assert (sub.ref, sub.commit_sha, sub.pipeline_url) == ("v1.2.0", "abc", URL)
    assert len(session.scalars(select(SubmissionDependency)).all()) == 1

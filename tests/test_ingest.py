import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from sbominator.config import get_settings
from sbominator.main import create_api_app, create_web_app
from sbominator.models import (
    ApiKey,
    IngestJob,
    Package,
    Project,
    Role,
    SbomSubmission,
    Status,
)
from sbominator.services import ingest
from sbominator.services.sbom import parse_sbom
from tests.conftest import fixture, login, make_user


@pytest.fixture
def queued(monkeypatch):
    monkeypatch.setattr(get_settings(), "ingest", "queue")


def count(session, model):
    session.expire_all()
    return session.scalar(select(func.count()).select_from(model))


def test_verdict_first_then_worker_registers(client, session, api_key, queued):
    h = {"X-API-Key": api_key}
    r = client.post("/api/v1/sbom?project=web/shop", content=fixture("cyclonedx.json"), headers=h).json()
    assert r["verdict"] == "allowed" and r["job_id"] and r["submission_id"] is None
    assert r["project"] == "web/shop" and all(d["first_seen"] and d["new"] for d in r["dependencies"])
    assert count(session, Package) == 0 and count(session, IngestJob) == 1  # nothing registered yet

    assert ingest.drain(session) == 1
    assert count(session, IngestJob) == 0
    sub = session.scalars(select(SbomSubmission)).one()
    assert sub.component_count == r["total"] and sub.project.path == "web/shop"
    assert session.scalars(select(Project)).one().last_submission_id == sub.id

    # a decision made in the meantime is in the next verdict straight away
    lodash = session.scalars(select(Package).where(Package.key == "pkg:npm/lodash")).one()
    lodash.status, lodash.reviewed_at = Status.blocked, datetime.now(timezone.utc)
    session.commit()
    r = client.post("/api/v1/sbom?project=web/shop", content=fixture("cyclonedx.json"), headers=h).json()
    assert r["verdict"] == "blocked" and not any(d["first_seen"] for d in r["dependencies"])
    assert ingest.drain(session) == 1
    assert session.scalars(select(SbomSubmission).order_by(SbomSubmission.id.desc())).first().verdict == Status.blocked

    make_user(session, "olle", Role.security)
    login(client, "olle")
    page = client.get("/admin").text
    assert "registered by a worker" in page and "Waiting</dt><dd>0" in page


def test_older_sbom_processed_late_does_not_replace_newer(session, api_key):
    parsed = parse_sbom(fixture("cyclonedx.json"))
    key_id = session.scalars(select(ApiKey.id)).first()
    ingest.enqueue(session, parsed, "web/shop", key_id)
    ingest.enqueue(session, parse_sbom(fixture("spdx.json")), "web/shop", key_id)
    old, new = session.scalars(select(IngestJob).order_by(IngestJob.id)).all()
    new.received_at = datetime.now(timezone.utc) + timedelta(seconds=10)
    old_id = old.id
    session.commit()
    # take the newer one first, as a second worker might
    old.run_after = datetime.now(timezone.utc) + timedelta(hours=1)
    session.commit()
    assert ingest.drain(session) == 1
    session.get(IngestJob, old_id).run_after = datetime.now(timezone.utc)
    session.commit()
    assert ingest.drain(session) == 1
    session.expire_all()
    project = session.scalars(select(Project)).one()
    assert project.last_submission.format == "spdx"  # the newer SBOM stays current
    assert count(session, SbomSubmission) == 2


def test_failed_job_is_retried_with_backoff(session):
    session.add(IngestJob(project_path="  /  ", payload={"format": "x", "spec_version": "", "dependencies": []},
                          attempts=0, last_error=""))
    session.commit()
    assert ingest.process_one(session) is True
    job = session.scalars(select(IngestJob)).one()
    assert job.attempts == 1 and "must not be empty" in job.last_error
    assert job.run_after > datetime.now(timezone.utc)
    assert ingest.process_one(session) is False  # not due yet
    job.attempts = ingest.MAX_ATTEMPTS
    session.commit()
    stats = ingest.stats(session)
    assert (stats["pending"], stats["failed"], stats["oldest"]) == (0, 1, None)
    assert [j.id for j in stats["failed_jobs"]] == [job.id]


def test_admin_sees_failed_jobs_and_runs_or_drops_them(client, session):
    from sbominator.models import Role

    make_user(session, "ops", Role.read, admin=True)
    payload = {"format": "x", "spec_version": "", "dependencies": []}
    bad = IngestJob(project_path="acme/broken", payload=payload, attempts=ingest.MAX_ATTEMPTS,
                    last_error="ValueError: project path must not be empty")
    waiting = IngestJob(project_path="acme/fine", payload=payload, attempts=1, last_error="")
    session.add_all([bad, waiting])
    session.commit()
    csrf = login(client, "ops")
    page = client.get("/admin").text
    assert "acme/broken" in page and "project path must not be empty" in page and "Run again" in page
    assert client.post(f"/admin/ingest/{waiting.id}/retry", data={"csrf": csrf}).status_code == 404
    client.post(f"/admin/ingest/{bad.id}/retry", data={"csrf": csrf})
    session.expire_all()
    assert (bad.attempts, bad.last_error) == (0, "")
    bad.attempts = ingest.MAX_ATTEMPTS
    session.commit()
    bad_id, waiting_id = bad.id, waiting.id
    client.post(f"/admin/ingest/{bad_id}/delete", data={"csrf": csrf})
    session.expire_all()
    assert {j.id for j in session.scalars(select(IngestJob))} == {waiting_id}
    assert "acme/broken" not in client.get("/admin").text


def test_worker_thread_wakes_on_notify(client, session, api_key, queued, monkeypatch):
    from sbominator import worker

    monkeypatch.setattr(get_settings(), "worker_poll_seconds", 30)  # must be woken by NOTIFY, not polling
    stop = threading.Event()
    t = threading.Thread(target=worker.run, args=(stop,), daemon=True)
    t.start()
    time.sleep(0.5)
    client.post("/api/v1/sbom?project=web/shop", content=fixture("cyclonedx.json"),
                headers={"X-API-Key": api_key})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and count(session, SbomSubmission) == 0:
        time.sleep(0.1)
    stop.set()
    assert count(session, SbomSubmission) == 1 and count(session, IngestJob) == 0
    t.join(timeout=35)


def test_api_and_web_run_separately(session, api_key):
    api = TestClient(create_api_app(), base_url="https://testserver")
    web = TestClient(create_web_app(), base_url="https://testserver")
    h = {"X-API-Key": api_key}
    assert api.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=h).status_code == 200
    assert api.get("/login").status_code == 404 and api.get("/docs").status_code == 200
    assert web.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=h).status_code == 404
    assert web.get("/login").status_code == 200 and web.get("/docs").status_code == 404
    assert "max-age" in web.get("/static/app.css").headers["cache-control"]
    assert api.get("/healthz").json()["ok"] and web.get("/healthz").json()["ok"]


def test_api_key_last_used_is_not_written_on_every_call(client, session, api_key):
    h = {"X-API-Key": api_key}
    client.get("/api/v1/packages", headers=h)
    first = session.scalars(select(ApiKey.last_used_at)).one()
    client.get("/api/v1/packages", headers=h)
    session.expire_all()
    assert session.scalars(select(ApiKey.last_used_at)).one() == first


def test_invalid_ingest_mode_refuses_start():
    from sbominator.config import Settings
    with pytest.raises(RuntimeError):
        Settings(secret_key="x" * 40, ingest="later").validate_for_startup()

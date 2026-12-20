"""NFR-14: Prometheus metrics on the API's /metrics."""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from sbominator.config import get_settings
from sbominator.main import create_app
from sbominator.models import IngestJob
from tests.conftest import ROOT

BOM = b'{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "a", "purl": "pkg:npm/a@1"}]}'


def value(text: str, line_start: str) -> float:
    for line in text.splitlines():
        if line.startswith(line_start):
            return float(line.rsplit(" ", 1)[1])
    raise AssertionError(f"{line_start} not in metrics")


def test_requests_verdicts_and_queue(client, session):
    for _ in range(2):
        assert client.post("/api/v1/check", content=BOM).status_code == 200
    now = datetime.now(timezone.utc)
    session.add_all([
        IngestJob(project_path="a", payload={}, received_at=now - timedelta(minutes=20), attempts=0, last_error=""),
        IngestJob(project_path="b", payload={}, received_at=now, attempts=5, last_error="boom"),
    ])
    session.commit()
    text = client.get("/metrics").text
    assert value(text, 'sbominator_http_requests_total{method="POST",route="/api/v1/check",status="200"}') >= 2
    assert value(text, 'sbominator_verdicts_total{endpoint="check",verdict="allowed"}') >= 2
    assert 'sbominator_http_request_duration_seconds_bucket{le="0.3",route="/api/v1/check"}' in text
    assert value(text, "sbominator_ingest_queue_jobs ") == 1
    assert 1150 < value(text, "sbominator_ingest_queue_oldest_seconds ") < 1300
    assert value(text, "sbominator_ingest_failed_jobs ") == 1
    assert value(text, "sbominator_database_up ") == 1
    assert 'sbominator_info{version="' in text


def test_token_and_switch(monkeypatch):
    monkeypatch.setattr(get_settings(), "metrics_token", "s3cret-scrape-token")
    c = TestClient(create_app("api"), base_url="https://testserver")
    assert c.get("/metrics").status_code == 401
    assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.get("/metrics", headers={"Authorization": "Bearer s3cret-scrape-token"}).status_code == 200
    monkeypatch.setattr(get_settings(), "metrics_enabled", False)
    assert TestClient(create_app("api"), base_url="https://testserver").get("/metrics").status_code == 404


def test_web_part_has_no_metrics():
    assert TestClient(create_app("web"), base_url="https://testserver").get("/metrics").status_code in (303, 404)


def test_worker_processes_are_added_up(tmp_path):
    env = {**os.environ, "PROMETHEUS_MULTIPROC_DIR": str(tmp_path)}
    count = "from sbominator import metrics; metrics.verdict('sbom', 'blocked')"
    for _ in range(2):  # two uvicorn workers
        subprocess.run([sys.executable, "-c", count], cwd=ROOT, env=env, check=True)
    show = "from sbominator import metrics; print(metrics.render()[0].decode())"
    out = subprocess.run([sys.executable, "-c", show], cwd=ROOT, env=env, check=True, capture_output=True, text=True)
    assert value(out.stdout, 'sbominator_verdicts_total{endpoint="sbom",verdict="blocked"}') == 2
    assert value(out.stdout, "sbominator_database_up ") == 1

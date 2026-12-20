"""/check works without an API key (developers on their own machine), stores nothing, and is rate limited."""

import json

from sqlalchemy import func, select

from sbominator.config import get_settings
from sbominator.models import Package, SbomSubmission

BOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"}]})


def test_check_without_a_key(client, session):
    r = client.post("/api/v1/check", content=BOM)
    assert r.status_code == 200 and r.json()["verdict"] == "allowed"
    assert session.scalar(select(func.count()).select_from(Package)) == 0
    assert session.scalar(select(func.count()).select_from(SbomSubmission)) == 0
    # a wrong key is still an error, and everything else still needs a key
    assert client.post("/api/v1/check", content=BOM, headers={"X-API-Key": "nope"}).status_code == 401
    assert client.post("/api/v1/sbom?project=a", content=BOM).status_code in (401, 403)
    assert client.get("/api/v1/lookup", params={"purl": "pkg:npm/a@1"}).status_code == 401


def test_check_can_require_a_key(client, api_key, monkeypatch):
    monkeypatch.setattr(get_settings(), "check_requires_key", True)
    assert client.post("/api/v1/check", content=BOM).status_code == 401
    assert client.post("/api/v1/check", content=BOM, headers={"X-API-Key": api_key}).status_code == 200


def test_anonymous_checks_are_rate_limited(client, api_key, monkeypatch):
    monkeypatch.setattr(get_settings(), "anonymous_check_per_minute", 2)
    assert [client.post("/api/v1/check", content=BOM).status_code for _ in range(3)] == [200, 200, 429]
    assert client.post("/api/v1/check", content=BOM, headers={"X-API-Key": api_key}).status_code == 200

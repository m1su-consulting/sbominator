"""NFR-5: the sign-in throttle and the limit on /check without a key hold across API instances (K-6)."""

import subprocess
import sys
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import text

from sbominator import throttle
from sbominator.config import get_settings
from sbominator.db import get_engine
from sbominator.main import create_app
from sbominator.models import Role
from tests.conftest import ROOT, make_user

BOM = b'{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}'


def test_anonymous_check_limit_is_shared_by_two_instances(monkeypatch):
    monkeypatch.setattr(get_settings(), "anonymous_check_per_minute", 3)
    a = TestClient(create_app(), base_url="https://testserver")
    b = TestClient(create_app(), base_url="https://testserver")
    codes = [c.post("/api/v1/check", content=BOM).status_code for c in (a, b, a, b, a)]
    assert codes == [200, 200, 200, 429, 429]


def test_sign_in_throttle_is_shared_by_two_instances(session):
    make_user(session, "olle", Role.security)
    a = TestClient(create_app(), base_url="https://testserver")
    b = TestClient(create_app(), base_url="https://testserver")
    for i in range(get_settings().login_max_failures):
        (a if i % 2 else b).post("/login", data={"username": "olle", "password": "nope"})
    r = b.post("/login", data={"username": "olle", "password": "password123"})
    assert r.status_code == 429


def test_another_process_counts_too():
    limit = throttle.RateLimit("proc", 2)
    assert limit.allow("10.0.0.1")
    code = "from sbominator import throttle; print(throttle.RateLimit('proc', 2).allow('10.0.0.1'))"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "True"
    assert not limit.allow("10.0.0.1")  # the other process used the second call
    assert limit.allow("10.0.0.2")


def test_window_slides_and_old_counters_are_pruned(monkeypatch):
    counter = throttle.SharedLimit("slide", 60)
    now = 1_000_000 * 60 + 15.0  # a quarter into a window
    monkeypatch.setattr(throttle.time, "time", lambda: now - 60)
    for _ in range(4):
        counter.hit("k")
    monkeypatch.setattr(throttle.time, "time", lambda: now)
    assert counter.count("k") == 3  # three quarters of the previous window still count
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE rate_limits SET expires_at = :t"), {"t": datetime.now(timezone.utc) - timedelta(1)})
    assert throttle.prune() == 1
    assert counter.count("k") == 0


def test_unlimited_when_zero():
    assert all(throttle.RateLimit("zero", 0).allow("x") for _ in range(5))

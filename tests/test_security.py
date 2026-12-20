import pytest
from fastapi.testclient import TestClient

from sbominator.config import Settings
from sbominator.main import create_app
from sbominator.models import Role, SbomSubmission
from tests.conftest import fixture, login, make_user


@pytest.mark.parametrize("secret", ["", "change-me", "short", "change-me-in-production-but-it-is-long-enough"])
def test_refuses_weak_secret(secret):
    with pytest.raises(RuntimeError):
        Settings(secret_key=secret, dev_mode=False).validate_for_startup()


def test_dev_mode_allows_weak_secret():
    Settings(secret_key="", dev_mode=True).validate_for_startup()


def test_security_headers_and_secure_cookie(client, session):
    make_user(session, "olle", Role.security)
    r = client.get("/login")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["strict-transport-security"].startswith("max-age=")
    r = client.post("/login", data={"username": "olle", "password": "password123"}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "secure" in cookie and "httponly" in cookie and "samesite=lax" in cookie


def test_login_throttled_after_failures(client, session):
    make_user(session, "olle", Role.security)
    for _ in range(5):
        assert client.post("/login", data={"username": "olle", "password": "nope"}).status_code == 200
    r = client.post("/login", data={"username": "olle", "password": "password123"})
    assert r.status_code == 429 and "Too many failed attempts" in r.text


def test_admin_rejects_short_password(client, session):
    from tests.conftest import login
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    r = client.post("/admin/users", data={"csrf": csrf, "username": "x", "password": "short1234", "role": "reporter"})
    assert "at least 12 characters" in r.text

def test_browser_session_cannot_submit_sboms(client, session):
    make_user(session, "rita", Role.read)
    login(client, "rita")
    r = client.post("/api/v1/sbom?project=acme/app", content=fixture("cyclonedx.json"))
    assert r.status_code == 403
    assert "API key" in r.json()["detail"]
    assert session.query(SbomSubmission).count() == 0
    # reading with the session still works, /check stores nothing
    assert client.post("/api/v1/check", content=fixture("cyclonedx.json")).status_code == 200
    assert client.get("/api/v1/packages").status_code == 200


def test_api_key_still_submits(client, api_key):
    r = client.post("/api/v1/sbom?project=acme/app", content=fixture("cyclonedx.json"), headers={"X-API-Key": api_key})
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/json"
    assert r.json()["project"] == "acme/app"


def test_oversized_content_length_refused_before_reading(client, api_key, monkeypatch):
    from sbominator.config import get_settings

    monkeypatch.setattr(get_settings(), "max_sbom_bytes", 1000)
    r = client.post("/api/v1/check", content=b"x" * 200_000, headers={"X-API-Key": api_key})
    assert r.status_code == 413
    r = client.post("/api/v1/check", content=b"{}", headers={"X-API-Key": api_key, "Content-Length": "abc"})
    assert r.status_code == 400


def test_password_change_ends_other_sessions(session):
    make_user(session, "olle", Role.security)
    laptop, stolen = TestClient(create_app(), base_url="https://testserver"), TestClient(create_app(), base_url="https://testserver")
    csrf = login(laptop, "olle")
    login(stolen, "olle")
    assert stolen.get("/", follow_redirects=False).status_code == 200
    r = laptop.post("/account/password", data={"csrf": csrf, "current": "password123", "new": "a-new-password-1",
                                               "repeat": "a-new-password-1"})
    assert "Password changed" in r.text
    assert laptop.get("/", follow_redirects=False).status_code == 200  # the session that changed it goes on
    assert stolen.get("/", follow_redirects=False).status_code == 303  # every other session is signed out


def test_cli_password_reset_ends_sessions(session):
    from sbominator.security import hash_password

    u = make_user(session, "pia", Role.read)
    c = TestClient(create_app(), base_url="https://testserver")
    login(c, "pia")
    u.password_hash = hash_password("another-password-1")
    session.commit()
    assert c.get("/", follow_redirects=False).status_code == 303

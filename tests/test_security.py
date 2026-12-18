import pytest

from sbominator.config import Settings
from sbominator.models import Role
from tests.conftest import make_user


@pytest.mark.parametrize("secret", ["", "change-me", "short", "change-me-in-production-but-it-is-long-enough"])
def test_refuses_weak_secret(secret):
    with pytest.raises(RuntimeError):
        Settings(secret_key=secret, dev_mode=False).validate_for_startup()


def test_dev_mode_allows_weak_secret():
    Settings(secret_key="", dev_mode=True).validate_for_startup()


def test_security_headers_and_secure_cookie(client, session):
    make_user(session, "olle", Role.owner)
    r = client.get("/login")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["strict-transport-security"].startswith("max-age=")
    r = client.post("/login", data={"username": "olle", "password": "password123"}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "secure" in cookie and "httponly" in cookie and "samesite=lax" in cookie


def test_login_throttled_after_failures(client, session):
    make_user(session, "olle", Role.owner)
    for _ in range(5):
        assert client.post("/login", data={"username": "olle", "password": "nope"}).status_code == 200
    r = client.post("/login", data={"username": "olle", "password": "password123"})
    assert r.status_code == 429 and "Too many failed attempts" in r.text


def test_admin_rejects_short_password(client, session):
    from tests.conftest import login
    make_user(session, "olle", Role.owner)
    csrf = login(client, "olle")
    r = client.post("/admin/users", data={"csrf": csrf, "username": "x", "password": "short1234", "role": "reporter"})
    assert "at least 12 characters" in r.text

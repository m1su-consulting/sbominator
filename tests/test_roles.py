"""The four roles of ADR 0013 (FR-30, FR-35): each change needs its role, and roles combine."""

import re

import pytest
from fastapi.routing import APIRoute

from sbominator.main import create_app
from sbominator.models import Role, parse_role, role_list
from tests.conftest import login, make_user

# Changes everyone signed in may make to their own account.
OWN_ACCOUNT = {"/login", "/logout", "/account/password", "/account/notifications"}


def _changes():
    """Every route in the web UI that changes something, with its path parameters filled in."""
    seen = []

    def walk(routes):
        for r in routes:
            if isinstance(r, APIRoute):
                if "POST" in r.methods and not r.path.startswith("/api/") and r.path not in OWN_ACCOUNT:
                    seen.append(re.sub(r"\{[^}]+\}", "1", r.path))
            for attr in ("router", "original_router"):
                sub = getattr(r, attr, None)
                if sub is not None:
                    walk(sub.routes)
                    break

    walk(create_app().router.routes)
    return sorted(set(seen))


CHANGES = _changes()


def test_every_change_is_found():
    assert len(CHANGES) >= 20 and "/packages/review" in CHANGES and "/admin/users" in CHANGES


@pytest.mark.parametrize("path", CHANGES)
def test_read_role_gets_403_on_every_change(client, session, path):
    make_user(session, "rita", Role.read)
    csrf = login(client, "rita")
    r = client.post(path, data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 403, (path, r.status_code)


def test_license_role_alone_cannot_decide_dependencies(client, session):
    make_user(session, "lena", Role.license, admin=False)
    csrf = login(client, "lena")
    for path in ("/packages/review", "/rules", "/tree/rule", "/packages/1", "/admin/users"):
        assert client.post(path, data={"csrf": csrf}).status_code == 403, path
    assert client.get("/admin").status_code == 403
    assert client.get("/packages").status_code == 200  # but can read everything


def test_security_and_license_together(client, session):
    make_user(session, "sam", Role.security, admin=False, also=(Role.license,))
    csrf = login(client, "sam")
    assert "security, license" in client.get("/account").text
    assert client.post("/packages/review", data={"csrf": csrf, "note": "test", "action": "allowed"}).status_code == 200
    assert client.get("/admin").status_code == 403  # admin is a role of its own


def test_old_role_names_are_accepted(caplog):
    assert parse_role("owner") == Role.security and parse_role("Reporter") == Role.read
    assert "deprecated" in caplog.text
    assert parse_role("license") == Role.license
    with pytest.raises(ValueError):
        parse_role("root")
    assert role_list(["read", Role.admin, "security", "read"]) == ["admin", "security", "read"]

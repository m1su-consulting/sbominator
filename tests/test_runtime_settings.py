"""Licence policy and vulnerability blocking switched on the Admin page, without a restart (FR-67)."""

import pytest
from sqlalchemy import select

from sbominator.config import Settings
from sbominator.models import AuditEvent, Role
from sbominator.services import osv, runtime_settings
from tests.conftest import login, make_user
from tests.test_licences import H, cdx, lid


def admin_page(client):
    return client.get("/admin").text


def test_admin_switches_the_licence_policy_on_and_off(client, session, api_key):
    make_user(session, "ada", Role.admin, admin=True)
    csrf = login(client, "ada")
    bom = cdx(("pkg:npm/a@1", lid("MIT")))
    assert client.post("/api/v1/check", content=bom, headers=H(api_key)).json()["verdict"] == "allowed"
    assert 'name="licence_policy" value="1" role="switch">' in admin_page(client)  # off, not checked

    r = client.post("/admin/verdict", data={"csrf": csrf, "licence_policy": "1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin#verdict"
    # MIT isn't approved yet, so the policy blocks it straight away, with no restart
    assert client.post("/api/v1/check", content=bom, headers=H(api_key)).json()["verdict"] == "blocked"
    assert 'name="licence_policy" value="1" role="switch" checked' in admin_page(client)
    event = session.scalars(select(AuditEvent).where(AuditEvent.action == "setting_changed")).one()
    assert event.details == {"name": "licence_policy", "old": False, "new": True}

    client.post("/admin/verdict", data={"csrf": csrf})  # the switch off: the browser sends nothing
    assert client.post("/api/v1/check", content=bom, headers=H(api_key)).json()["verdict"] == "allowed"


def test_admin_sets_vulnerability_blocking(client, session):
    make_user(session, "ada", Role.admin, admin=True)
    csrf = login(client, "ada")
    assert osv.block_threshold() is None and runtime_settings.block_on_cvss() is None
    client.post("/admin/verdict", data={"csrf": csrf, "block_on_severity": "high", "block_on_cvss": "9,5"})
    assert osv.block_threshold() == osv.severity_rank("HIGH")
    assert runtime_settings.block_on_cvss() == 9.5
    page = admin_page(client)
    assert '<option value="HIGH" selected>' in page and 'value="9.5"' in page

    r = client.post("/admin/verdict", data={"csrf": csrf, "block_on_cvss": "11"}, follow_redirects=True)
    assert "number from 0.1 to 10" in r.text
    assert runtime_settings.block_on_cvss() == 9.5  # nothing saved
    client.post("/admin/verdict", data={"csrf": csrf})
    assert osv.block_threshold() is None and runtime_settings.block_on_cvss() is None


def test_settings_from_the_environment_win_and_are_shown_as_fixed(client, session, monkeypatch):
    fixed = Settings(secret_key="x" * 40, licence_policy=True)
    monkeypatch.setattr(runtime_settings, "get_settings", lambda: fixed)
    make_user(session, "ada", Role.admin, admin=True)
    csrf = login(client, "ada")
    client.post("/admin/verdict", data={"csrf": csrf})  # tries to turn it off
    assert runtime_settings.licence_policy() is True
    assert "Fixed by SBOMINATOR_LICENCE_POLICY" in admin_page(client)


def test_only_admins_change_settings(client, session):
    make_user(session, "sec", Role.security, admin=False)
    csrf = login(client, "sec")
    r = client.post("/admin/verdict", data={"csrf": csrf, "licence_policy": "1"}, follow_redirects=False)
    assert r.status_code == 403
    assert runtime_settings.licence_policy() is False


@pytest.mark.parametrize("raw, value", [("", None), ("7", 7.0), ("9.8", 9.8)])
def test_cvss_values(raw, value):
    assert runtime_settings.clean("block_on_cvss", raw) == value

"""Notifications: events, rules, channels, digests, retries and the owner-only account settings."""

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, text

from sbominator.config import get_settings
from sbominator.models import NotificationEvent, NotificationRule, Package, Role, Status
from sbominator.services import notify
from tests.conftest import fixture, login, make_user


class Receiver:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, text="ok")

    def json(self, i=-1) -> dict:
        return json.loads(self.requests[i].content)


class FakeSMTP:
    sent: list = []
    calls: list = []

    def __init__(self, host, port, timeout=None, **kw):
        FakeSMTP.calls.append(("connect", host, port))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        FakeSMTP.calls.append(("starttls",))

    def login(self, user, password):
        FakeSMTP.calls.append(("login", user))

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


@pytest.fixture
def receiver(monkeypatch):
    r = Receiver()
    monkeypatch.setattr(notify, "_transport", httpx.MockTransport(r))
    monkeypatch.setattr(get_settings(), "public_url", "https://sbom.example.com")
    return r


@pytest.fixture
def smtp(monkeypatch):
    FakeSMTP.sent, FakeSMTP.calls = [], []
    s = get_settings()
    monkeypatch.setattr(notify, "_smtp_factory", FakeSMTP)
    monkeypatch.setattr(s, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(s, "smtp_username", "mailer")
    monkeypatch.setattr(s, "smtp_from", "SBOMinator <sbom@example.com>")
    monkeypatch.setattr(s, "smtp_security", "starttls")
    return FakeSMTP


def rule(session, channel="webhook", target="https://hooks.example.com/in", kinds=None, **kw) -> NotificationRule:
    r = NotificationRule(name=kw.pop("name", channel), channel=channel, target=target,
                         kinds=kinds or list(notify.KINDS), cursor=notify.latest_event_id(session), **kw)
    session.add(r)
    session.commit()
    return r


def submit(client, api_key, project="acme/payments/api", name="cyclonedx.json"):
    r = client.post(f"/api/v1/sbom?project={project}", content=fixture(name),
                    headers={"X-API-Key": api_key, "Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    return r.json()


def events(session, kind=None):
    q = select(NotificationEvent).order_by(NotificationEvent.id)
    return [e for e in session.scalars(q) if kind is None or e.kind == kind]


# ------------------------------------------------------------------ events
def test_new_dependencies_once_per_package(client, session, api_key):
    submit(client, api_key)
    first = events(session, "new_dependencies")
    assert len(first) == 1 and first[0].project_path == "acme/payments/api"
    assert first[0].payload["count"] == len(first[0].payload["packages"]) > 0
    submit(client, api_key, project="acme/other")  # same packages elsewhere: not new any more
    assert len(events(session, "new_dependencies")) == 1


def test_project_becoming_blocked(client, session, api_key):
    submit(client, api_key)
    pkg = session.scalars(select(Package)).first()
    pkg.status, pkg.reviewed_at = Status.blocked, datetime.now(timezone.utc)
    session.commit()
    submit(client, api_key)
    submit(client, api_key)  # still blocked: no second notice
    blocked = events(session, "sbom_blocked")
    assert len(blocked) == 1 and blocked[0].payload["blocked"][0]["purl"].startswith(pkg.key)


def test_check_only_stores_no_events(client, session, api_key):
    r = client.post("/api/v1/check", content=fixture("cyclonedx.json"),
                    headers={"X-API-Key": api_key, "Content-Type": "application/json"})
    assert r.status_code == 200
    assert [e.kind for e in events(session)] == ["admin"]  # only the API key being created


def test_decisions_and_admin_changes_come_from_the_audit_log(client, session, api_key):
    submit(client, api_key)
    make_user(session, "olle", Role.security)
    csrf = login(client, "olle")
    pkg = session.scalars(select(Package)).first()
    client.post(f"/packages/{pkg.id}", data={"csrf": csrf, "action": "blocked", "note": "bad"})
    client.post("/admin/group-links", data={"csrf": csrf, "group_name": "sec", "role": "owner"})
    kinds = [e.kind for e in events(session)]
    assert "decision" in kinds and "admin" in kinds
    decision = events(session, "decision")[0]
    assert decision.payload["actor"] == "olle" and "blocked" in notify.describe(decision)


def test_new_vulnerability_on_a_version_in_use(client, session, api_key, monkeypatch):
    from sbominator.models import PackageVersion, Vulnerability
    from sbominator.services import osv

    submit(client, api_key)
    ver = session.scalars(select(PackageVersion)).first()
    session.add(Vulnerability(id="GHSA-test-1", summary="Bad thing", severity="HIGH"))
    session.commit()
    osv._record(session, {ver: ["GHSA-test-1"]}, {"checked": 0, "vulnerable": 0})
    osv._record(session, {ver: ["GHSA-test-1"]}, {"checked": 0, "vulnerable": 0})  # nothing new the second time
    found = events(session, "vulnerability")
    assert len(found) == 1 and found[0].severity == "HIGH" and found[0].project_path == "acme/payments/api"
    assert "GHSA-test-1 (HIGH)" in notify.describe(found[0])


# ------------------------------------------------------------------ matching
def test_rule_filters(session):
    r = NotificationRule(kinds=["vulnerability", "new_dependencies", "admin"], project_prefix="acme/payments",
                         min_severity="HIGH")
    ev = lambda **kw: NotificationEvent(**{"kind": "vulnerability", "project_path": "acme/payments/api",  # noqa: E731
                                           "severity": "CRITICAL", **kw})
    assert notify.matches(r, ev())
    assert not notify.matches(r, ev(severity="MODERATE"))
    assert not notify.matches(r, ev(project_path="acme/paymentsx"))
    assert notify.matches(r, ev(project_path="acme/payments"))
    assert not notify.matches(r, ev(kind="decision"))
    assert notify.matches(r, ev(kind="admin", project_path=""))
    r.user_id = 1  # owners' own rules never carry admin events
    assert not notify.matches(r, ev(kind="admin", project_path=""))


# ------------------------------------------------------------------ channels and delivery
def test_webhook_is_signed_and_batched(client, session, api_key, receiver):
    r = rule(session, secret="s3cret", kinds=["new_dependencies"])
    submit(client, api_key)
    submit(client, api_key, project="acme/web", name="spdx.json")
    assert notify.dispatch(session) == {"sent": 1, "failed": 0}
    req = receiver.requests[0]
    body = req.content
    assert req.headers["X-SBOMinator-Signature"] == "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    data = json.loads(body)
    assert data["source"] == "sbominator" and len(data["events"]) == 2
    assert {e["project"] for e in data["events"]} == {"acme/payments/api", "acme/web"}
    assert notify.dispatch(session) == {"sent": 0, "failed": 0}  # nothing twice
    session.refresh(r)
    assert r.last_sent_at and r.cursor == notify.latest_event_id(session)


def test_slack_and_teams_messages(client, session, api_key, receiver):
    rule(session, "slack", "https://hooks.slack.com/services/x", kinds=["new_dependencies"])
    rule(session, "teams", "https://prod.westeurope.logic.azure.com/workflows/x", kinds=["new_dependencies"])
    submit(client, api_key)
    notify.dispatch(session)
    by_host = {r.url.host: json.loads(r.content) for r in receiver.requests}
    slack = by_host["hooks.slack.com"]
    assert "new dependenc" in slack["text"] and slack["blocks"][1]["type"] == "section"
    assert "https://sbom.example.com/packages?new=1" in json.dumps(slack)
    card = by_host["prod.westeurope.logic.azure.com"]["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["actions"][0]["url"] == "https://sbom.example.com/packages?new=1"


def test_email_to_a_list(client, session, api_key, smtp):
    rule(session, "email", "sec@example.com, Ops <ops@example.com>", kinds=["new_dependencies"])
    submit(client, api_key)
    notify.dispatch(session)
    msg = smtp.sent[0]
    assert msg["To"] == "sec@example.com, ops@example.com" and "new dependenc" in msg["Subject"]
    assert ("starttls",) in smtp.calls and ("login", "mailer") in smtp.calls
    assert "acme/payments/api" in msg.get_content()


def test_failures_are_retried_later_without_losing_events(client, session, api_key, receiver):
    r = rule(session, kinds=["new_dependencies"])
    submit(client, api_key)
    receiver.status = 500
    assert notify.dispatch(session)["failed"] == 1
    session.refresh(r)
    assert r.failures == 1 and "500" in r.last_error and r.next_attempt_at
    assert notify.dispatch(session) == {"sent": 0, "failed": 0}  # backing off
    receiver.status = 200
    r.next_attempt_at = None
    session.commit()
    assert notify.dispatch(session)["sent"] == 1
    session.refresh(r)
    assert r.failures == 0 and r.last_error == "" and len(receiver.requests) == 2


def test_digest_collects_until_the_interval_has_passed(client, session, api_key, receiver):
    r = rule(session, kinds=["new_dependencies"], digest_minutes=60)
    submit(client, api_key)
    assert notify.dispatch(session)["sent"] == 1
    submit(client, api_key, project="acme/web", name="spdx.json")
    assert notify.dispatch(session)["sent"] == 0  # sent less than an hour ago
    r.last_sent_at = datetime.now(timezone.utc) - timedelta(minutes=61)
    session.commit()
    assert notify.dispatch(session)["sent"] == 1


def test_events_not_wanted_just_move_the_cursor(client, session, api_key, receiver):
    r = rule(session, kinds=["vulnerability"])
    submit(client, api_key)
    assert notify.dispatch(session) == {"sent": 0, "failed": 0}
    session.refresh(r)
    assert r.cursor == notify.latest_event_id(session) and not receiver.requests


def test_prune_keeps_recent_events(session):
    notify.record(session, "admin", {})
    session.commit()
    session.execute(text("UPDATE notification_events SET created_at = now() - interval '40 days'"))
    notify.record(session, "admin", {})
    session.commit()
    assert notify.prune(session) == 1 and len(events(session)) == 1


# ------------------------------------------------------------------ admin UI
def test_admin_creates_tests_pauses_and_removes_rules(client, session, receiver):
    make_user(session, "root", Role.security)
    csrf = login(client, "root")
    r = client.post("/admin/notifications", data={
        "csrf": csrf, "name": "Security team", "channel": "webhook", "target": "https://hooks.example.com/x",
        "kinds": ["new_dependencies", "vulnerability"], "project_prefix": "/acme/", "min_severity": "high",
        "digest_minutes": "15"})
    assert "created" in r.text and "Signing secret" in r.text
    saved = session.scalars(select(NotificationRule)).one()
    assert (saved.kinds, saved.project_prefix, saved.min_severity, saved.digest_minutes) == (
        ["new_dependencies", "vulnerability"], "acme", "HIGH", 15)
    assert "Signing secret" not in client.get("/admin").text  # shown once
    assert "Test message sent" in client.post(f"/admin/notifications/{saved.id}/test", data={"csrf": csrf}).text
    assert receiver.json()["events"][0]["test"] is True
    client.post(f"/admin/notifications/{saved.id}/toggle", data={"csrf": csrf})
    session.refresh(saved)
    assert not saved.enabled
    client.post(f"/admin/notifications/{saved.id}/delete", data={"csrf": csrf})
    assert session.scalars(select(NotificationRule)).first() is None


def test_admin_rule_validation(client, session):
    make_user(session, "root", Role.security)
    csrf = login(client, "root")
    base = {"csrf": csrf, "name": "x", "channel": "slack", "target": "https://hooks.slack.com/x",
            "kinds": ["new_dependencies"]}
    assert "https://" in client.post("/admin/notifications", data={**base, "target": "ftp://x"}).text
    assert "email addresses" in client.post("/admin/notifications", data={**base, "channel": "email",
                                                                          "target": "nobody"}).text
    assert "at least one" in client.post("/admin/notifications", data={**base, "kinds": []}).text
    assert "severity" in client.post("/admin/notifications", data={**base, "min_severity": "awful"}).text
    assert "digest" in client.post("/admin/notifications", data={**base, "digest_minutes": "7"}).text
    assert "channel" in client.post("/admin/notifications", data={**base, "channel": "pager"}).text


def test_reporters_and_non_admins_cannot_manage_rules(client, session):
    make_user(session, "rita", Role.read)
    csrf = login(client, "rita")
    assert client.post("/admin/notifications", data={"csrf": csrf, "name": "x", "channel": "slack",
                                                     "target": "https://x", "kinds": ["admin"]}).status_code == 403


# ------------------------------------------------------------------ owners' own email
def test_owner_turns_on_email_for_themselves(client, session, api_key, smtp):
    make_user(session, "olle", Role.security, admin=False)
    csrf = login(client, "olle")
    page = client.get("/account").text
    assert "Email notifications" in page and "Administration" not in page
    r = client.post("/account/notifications", data={"csrf": csrf, "enabled": "1", "email": "olle@example.com",
                                                    "kinds": ["new_dependencies", "admin"], "digest_minutes": "0"})
    assert "saved" in r.text
    mine = session.scalars(select(NotificationRule)).one()
    assert mine.kinds == ["new_dependencies"] and mine.user_id is not None  # admin events are not for owners
    submit(client, api_key)
    assert notify.dispatch(session)["sent"] == 1
    assert smtp.sent[0]["To"] == "olle@example.com"
    client.post("/account/notifications", data={"csrf": csrf})
    session.refresh(mine)
    assert not mine.enabled


def test_reporters_get_no_notifications(client, session):
    make_user(session, "rita", Role.read)
    csrf = login(client, "rita")
    assert "Email notifications" not in client.get("/account").text
    r = client.post("/account/notifications", data={"csrf": csrf, "enabled": "1", "email": "r@example.com",
                                                    "kinds": ["new_dependencies"]})
    assert "for the security and license roles" in r.text and session.scalars(select(NotificationRule)).first() is None


def test_owner_who_loses_the_role_stops_getting_email(client, session, api_key, smtp):
    u = make_user(session, "olle", Role.security)
    u.email = "olle@example.com"
    session.add(NotificationRule(name="olle", channel="email", user_id=u.id, kinds=["new_dependencies"]))
    u.roles = ["admin", "read"]
    session.commit()
    submit(client, api_key)
    assert notify.dispatch(session)["sent"] == 0 and smtp.sent == []


def test_email_without_smtp_is_a_clear_error(session, monkeypatch):
    monkeypatch.setattr(get_settings(), "smtp_host", "")
    r = NotificationRule(name="x", channel="email", target="a@example.com", kinds=["admin"])
    with pytest.raises(notify.DeliveryError, match="SMTP_HOST"):
        notify.send_test(r)

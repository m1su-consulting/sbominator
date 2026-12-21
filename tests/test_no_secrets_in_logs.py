"""NFR-11: no password, key or token reaches the log, on the happy paths or when things go wrong.

Every secret used below is a distinctive string. The flows run with every logger at DEBUG, and the whole captured
log (messages, arguments and tracebacks) must not contain any of them.
"""

import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from sbominator.config import get_settings
from sbominator.main import create_app
from sbominator.models import Role
from sbominator.services import notify
from tests.conftest import fixture, login, make_user
from tests.test_notify import rule
from tests.test_sso import idp, link, sso_login  # noqa: F401 - idp is a fixture

PASSWORD = "pw-Zq8sSECRET-user-password"
WRONG_PASSWORD = "pw-Zq8sSECRET-wrong-password"
ROOT_PASSWORD = "pw-Zq8sSECRET-root-password"
CLIENT_SECRET = "cs-Zq8sSECRET-oidc-client"
SMTP_PASSWORD = "smtp-Zq8sSECRET-password"
METRICS_TOKEN = "mt-Zq8sSECRET-metrics-token"
WEBHOOK_PATH = "/services/T000/B000/hook-Zq8sSECRET-slack-path"
WEBHOOK_SECRET = "wh-Zq8sSECRET-signing"


@pytest.fixture
def all_logs(caplog):
    """Everything at DEBUG, as configured in production otherwise (libraries keep the levels SBOMinator and they
    set themselves, e.g. httpx at WARNING and SQLAlchemy without SQL echo)."""
    caplog.set_level(logging.DEBUG)
    logging.getLogger("sbominator").setLevel(logging.DEBUG)
    yield caplog
    logging.getLogger("sbominator").setLevel(logging.NOTSET)


def _log_text(caplog) -> str:
    parts = []
    for r in caplog.records:
        if r.name.startswith("httpx2"):  # the test client's own requests to the app, not SBOMinator's
            continue
        parts.append(r.getMessage())
        if r.exc_info:
            parts.append(logging.Formatter().formatException(r.exc_info))
    return "\n".join(parts)


def test_no_secret_reaches_the_log(client, session, api_key, idp, monkeypatch, all_logs, capsys):  # noqa: F811
    from sbominator.cli import main

    s = get_settings()
    monkeypatch.setattr(s, "oidc_client_secret", CLIENT_SECRET)
    monkeypatch.setattr(s, "smtp_password", SMTP_PASSWORD)
    monkeypatch.setattr(s, "metrics_token", METRICS_TOKEN)
    secrets = [PASSWORD, WRONG_PASSWORD, ROOT_PASSWORD, CLIENT_SECRET, SMTP_PASSWORD, METRICS_TOKEN,
               "Zq8sSECRET", api_key, s.secret_key]

    # passwords: CLI, sign-in that fails and succeeds, the root account
    assert main(["create-user", "dana", "--role", "security", "--password", PASSWORD]) == 0
    assert client.post("/login", data={"username": "dana", "password": WRONG_PASSWORD}).status_code == 200
    login(client, "dana", PASSWORD)
    make_user(session, "root", Role.security)
    assert main(["set-password", "root", "--password", ROOT_PASSWORD]) == 0

    # API keys: a good one, a wrong one, and a new one from the CLI (printed for the person, not logged)
    h = {"X-API-Key": api_key, "Content-Type": "application/json"}
    assert client.post("/api/v1/sbom?project=acme/api", content=fixture("cyclonedx.json"), headers=h).status_code == 200
    assert client.post("/api/v1/sbom?project=acme/api", content=fixture("cyclonedx.json"),
                       headers={"X-API-Key": api_key[:-4] + "XXXX"}).status_code == 401
    assert main(["create-api-key", "another"]) == 0
    printed_key = capsys.readouterr().out.strip().splitlines()[-1]
    secrets.append(printed_key)

    # single sign-on: a good login (code, tokens, client secret) and a refused one
    link(session, "devs", "read")
    sso_client = TestClient(create_app(), base_url="https://testserver")
    assert sso_login(sso_client, idp, groups=["devs"], preferred_username="erik").status_code == 303
    idp.token_overrides = {"aud": "someone-else"}
    assert sso_login(TestClient(create_app(), base_url="https://testserver"), idp, groups=["devs"]).status_code == 403
    idp.token_overrides = {}
    secrets += [idp.id_token(), "the-code"]

    # notifications: a webhook whose URL is itself the secret (as with Slack), signed, that fails
    def refuse(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="server error")
    monkeypatch.setattr(notify, "_transport", httpx.MockTransport(refuse))
    rule(session, channel="slack", target=f"https://hooks.slack.example{WEBHOOK_PATH}", secret=WEBHOOK_SECRET)
    client.post("/api/v1/sbom?project=acme/web", content=fixture("spdx.json"), headers=h)
    assert notify.dispatch(session)["failed"] == 1
    secrets += [WEBHOOK_PATH, WEBHOOK_SECRET]

    # metrics: wrong and right token
    metrics = TestClient(create_app("api"), base_url="https://testserver")
    assert metrics.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert metrics.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"}).status_code == 200

    text = _log_text(all_logs)
    assert text, "nothing was logged, so the test proves nothing"
    leaked = [x for x in secrets if x and x in text]
    assert leaked == [], f"secrets in the log: {leaked}"

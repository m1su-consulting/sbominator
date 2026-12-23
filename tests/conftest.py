import os
from pathlib import Path

import pytest

os.environ.setdefault("SBOMINATOR_DATABASE_URL", "postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator_test")
os.environ["SBOMINATOR_INTERNAL_PURL_PREFIXES"] = "pkg:npm/%40acme/"
os.environ["SBOMINATOR_OSV_ENABLED"] = "false"
os.environ["SBOMINATOR_INGEST"] = "inline"  # most tests read what /sbom registered right away
os.environ["SBOMINATOR_EMBEDDED_WORKER"] = "false"
os.environ["SBOMINATOR_SECRET_KEY"] = "test-secret-key-that-is-long-enough-1234"

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from sbominator.db import get_engine, get_session  # noqa: E402
from sbominator.main import create_app  # noqa: E402
from sbominator.models import Role, User, role_list  # noqa: E402
from sbominator.security import create_api_key, hash_password  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session", autouse=True)
def _migrate():
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    # Start from an empty schema so a test database left at another branch's revision still works.
    with get_engine().begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    command.upgrade(cfg, "head")


@pytest.fixture(autouse=True)
def _clean():
    with get_engine().begin() as conn:
        conn.execute(text(
            "TRUNCATE vulnerability_exceptions, runtime_settings, rate_limits, license_rules, notification_events, notification_rules, group_links, ingest_jobs, osv_affected, osv_downloads, osv_imports, version_vulnerabilities, vulnerabilities, internal_namespaces, namespace_rules, range_rules, project_dependencies, sbom_submissions, projects, package_versions, packages, "
            "audit_events, api_keys, users RESTART IDENTITY CASCADE"
        ))
    from sbominator.services import runtime_settings

    runtime_settings.clear_cache()
    yield


@pytest.fixture
def session():
    gen = get_session()
    s = next(gen)
    yield s
    s.close()


@pytest.fixture
def client():
    return TestClient(create_app(), base_url="https://testserver")


@pytest.fixture
def api_key(session):
    _, plain = create_api_key(session, "ci", None)
    return plain


def make_user(session, username: str, role: Role, password: str = "password123", admin: bool | None = None,
              also: tuple[Role, ...] = ()) -> User:
    # security users are also admins unless told otherwise, as owners were after the 0009 upgrade
    roles = {role, *also} | ({Role.admin} if (role == Role.security if admin is None else admin) else set())
    u = User(username=username, display_name=username.title(), password_hash=hash_password(password),
             roles=role_list(roles))
    session.add(u)
    session.commit()
    return u


def login(client: TestClient, username: str, password: str = "password123") -> str:
    r = client.post("/login", data={"username": username, "password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    page = client.get("/").text
    import re
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()

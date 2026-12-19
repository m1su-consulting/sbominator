"""Settings from the config file, secret files and environment variables."""

from pathlib import Path

import pytest

from sbominator.config import Settings, flatten

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """No SBOMINATOR_* variables from the test run, and no .env file."""
    import os

    for name in list(os.environ):
        if name.startswith("SBOMINATOR_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_config_file_tables_become_settings(isolated, monkeypatch):
    cfg = write(isolated / "c.toml", """
local_login = false
[oidc]
issuer = "https://kc/realms/acme"
client_id = "sbominator"
[group_sync]
source = "keycloak"
interval_minutes = 15
[ldap]
active_directory = false
[osv]
download_url = "https://nexus/repository/osv"
""")
    monkeypatch.setenv("SBOMINATOR_CONFIG_FILE", str(cfg))
    s = Settings()
    assert (s.local_login, s.oidc_issuer, s.oidc_client_id, s.group_sync, s.group_sync_interval_minutes,
            s.ldap_active_directory, s.osv_download_url) == (
        False, "https://kc/realms/acme", "sbominator", "keycloak", 15, False, "https://nexus/repository/osv")


def test_variables_win_and_empty_variables_count_as_unset(isolated, monkeypatch):
    cfg = write(isolated / "c.toml", '[oidc]\nissuer = "https://from-file"\nclient_id = "file"\n')
    monkeypatch.setenv("SBOMINATOR_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("SBOMINATOR_OIDC_CLIENT_ID", "from-env")
    monkeypatch.setenv("SBOMINATOR_OIDC_ISSUER", "")  # docker compose passes ${X:-} like this
    s = Settings()
    assert (s.oidc_issuer, s.oidc_client_id) == ("https://from-file", "from-env")


def test_secret_files_beat_the_config_file(isolated, monkeypatch):
    secrets = isolated / "secrets"
    secrets.mkdir()
    write(secrets / "SBOMINATOR_OIDC_CLIENT_SECRET", "s3cret\n")
    cfg = write(isolated / "c.toml", '[oidc]\nclient_secret = "in-file"\n')
    monkeypatch.setenv("SBOMINATOR_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("SBOMINATOR_SECRETS_DIR", str(secrets))
    from sbominator.config import get_settings

    get_settings.cache_clear()
    try:
        assert get_settings().oidc_client_secret == "s3cret"
    finally:
        get_settings.cache_clear()


def test_typos_and_bad_files_are_refused(isolated, monkeypatch):
    cfg = write(isolated / "c.toml", '[oidc]\nisuer = "x"\n')
    monkeypatch.setenv("SBOMINATOR_CONFIG_FILE", str(cfg))
    with pytest.raises(RuntimeError, match="oidc_isuer"):
        Settings()
    write(cfg, "this is = not [toml")
    with pytest.raises(RuntimeError, match="Cannot read"):
        Settings()
    write(cfg, "[a.b]\nc = 1\n")
    with pytest.raises(RuntimeError, match="nested too deep"):
        Settings()
    monkeypatch.setenv("SBOMINATOR_CONFIG_FILE", str(isolated / "missing.toml"))
    with pytest.raises(RuntimeError, match="does not exist"):
        Settings()


def test_no_config_file_is_fine(isolated):
    assert Settings().group_sync == ""


def test_example_file_is_valid_and_complete(isolated, monkeypatch):
    """Every key in the example, uncommented, is a real setting."""
    import re
    import tomllib

    lines = []
    for line in (ROOT / "config.example.toml").read_text().splitlines():
        m = re.match(r"# ([a-z_]+ = .+?)(\s+#.*)?$", line)
        lines.append(m.group(1) if m else line)
    doc = tomllib.loads("\n".join(lines))
    unknown = set(flatten(doc)) - set(Settings.model_fields)
    assert not unknown

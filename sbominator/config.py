"""Settings.

Where a value comes from, first match wins:

1. an environment variable ``SBOMINATOR_<NAME>`` (an empty one counts as not set)
2. ``.env`` in the working directory
3. a file named ``SBOMINATOR_<NAME>`` in ``SBOMINATOR_SECRETS_DIR`` (default ``/run/secrets``: Docker and
   Kubernetes secrets), so passwords need not be in the environment
4. the config file ``SBOMINATOR_CONFIG_FILE`` (default ``/etc/sbominator/config.toml``), see
   ``config.example.toml``
5. the defaults below
"""

import os
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import PrivateAttr
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

DEFAULT_CONFIG_FILE = "/etc/sbominator/config.toml"
DEFAULT_SECRETS_DIR = "/run/secrets"
# [group_sync] source = "keycloak" reads better than group_sync = "keycloak"
_RENAMED = {"group_sync_source": "group_sync"}


def config_file_path() -> Path | None:
    """The config file to read, or None. A file named explicitly must exist; the default one may be missing."""
    named = os.environ.get("SBOMINATOR_CONFIG_FILE", "").strip()
    if named:
        path = Path(named)
        if not path.is_file():
            raise RuntimeError(f"SBOMINATOR_CONFIG_FILE={named} does not exist")
        return path
    path = Path(DEFAULT_CONFIG_FILE)
    return path if path.is_file() else None


def flatten(doc: dict, path: str = "config file") -> dict[str, Any]:
    """[oidc] issuer = "..." becomes oidc_issuer; top-level keys stay as they are."""
    out: dict[str, Any] = {}
    for key, value in doc.items():
        if isinstance(value, dict):
            for sub, inner in value.items():
                if isinstance(inner, dict):
                    raise RuntimeError(f"{path}: [{key}.{sub}] is nested too deep")
                out[_RENAMED.get(f"{key}_{sub}", f"{key}_{sub}")] = inner
        else:
            out[key] = value
    return out


class TomlFileSource(PydanticBaseSettingsSource):
    def __init__(self, settings_cls: type[BaseSettings]):
        super().__init__(settings_cls)
        self.values: dict[str, Any] = {}
        path = config_file_path()
        if path is None:
            return
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise RuntimeError(f"Cannot read {path}: {e}") from e
        self.values = flatten(doc, str(path))
        unknown = sorted(set(self.values) - set(settings_cls.model_fields))
        if unknown:  # a typo would otherwise be ignored without a word
            raise RuntimeError(f"{path}: unknown setting(s): {', '.join(unknown)}")

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        return self.values.get(field_name), field_name, False

    def __call__(self) -> dict[str, Any]:
        return {k: v for k, v in self.values.items() if v is not None}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SBOMINATOR_", env_file=".env", extra="ignore",
                                      env_ignore_empty=True)

    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, env_settings, dotenv_settings,
                                   file_secret_settings):
        return init_settings, env_settings, dotenv_settings, file_secret_settings, TomlFileSource(settings_cls)

    # the names the sources above set, as loaded (not attributes assigned later); see is_set()
    _loaded: frozenset[str] = PrivateAttr(default=frozenset())

    def model_post_init(self, context: Any) -> None:
        self._loaded = frozenset(self.model_fields_set)

    def is_set(self, name: str) -> bool:
        """True when the environment, .env, a secret file or config.toml gave this setting a value."""
        return name in self._loaded

    database_url: str = "postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator"
    # Connections per process: pool size plus overflow. Keep (pool + overflow) x processes below Postgres'
    # max_connections.
    db_pool_size: int = 10
    db_max_overflow: int = 10
    # How POST /api/v1/sbom records what it receives:
    #   queue  - answer with the verdict straight away and let a worker register the SBOM (fast; default)
    #   inline - register before answering (slower, but the submission id is in the response)
    ingest: str = "queue"
    # Run a worker thread inside the web process. Turn off when separate worker containers run
    # (`python -m sbominator.worker`).
    embedded_worker: bool = True
    # The worker wakes up on new jobs at once (LISTEN/NOTIFY); this is only the fallback polling interval.
    worker_poll_seconds: float = 5
    # How often the worker refreshes vulnerability data that is older than SBOMINATOR_OSV_MAX_AGE_HOURS.
    worker_scan_interval_minutes: int = 60
    # API keys record when they were last used at most this often, to avoid a write on every call.
    api_key_touch_seconds: int = 300
    # Signs login sessions. Required, at least 32 characters. Generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"
    secret_key: str = ""
    # Development mode: allows a weak secret and cookies over plain HTTP. Never enable in production.
    dev_mode: bool = False
    session_max_age_seconds: int = 8 * 3600
    # Failed logins allowed per username and per client IP within the window before sign-in is paused.
    login_max_failures: int = 5
    login_window_seconds: int = 15 * 60
    # Comma separated purl prefixes treated as in-house code, e.g. "pkg:npm/@acme/,pkg:maven/se.acme"
    internal_purl_prefixes: str = ""
    max_sbom_bytes: int = 50 * 1024 * 1024
    # Vulnerability data from OSV.dev
    osv_enabled: bool = True
    # "api": ask api.osv.dev. "local": use the OSV database imported with `sbominator osv-import`/`osv-sync`,
    # no network needed (airgapped installations).
    osv_source: str = "api"
    osv_url: str = "https://api.osv.dev"
    osv_timeout_seconds: float = 10
    # Where `osv-sync` downloads the ecosystem zips from. Point it at an internal mirror such as a Nexus or
    # Artifactory raw proxy of the OSV bucket. "<url>/<Ecosystem>/all.zip" is fetched, unless the URL contains
    # "{ecosystem}", e.g. "https://nexus.example/repository/osv/{ecosystem}/all.zip".
    osv_download_url: str = "https://osv-vulnerabilities.storage.googleapis.com"  # same as osv_local.OSV_BUCKET
    # Credentials for the mirror: username + password (basic auth, also Nexus user tokens) or a bearer token.
    osv_download_username: str = ""
    osv_download_password: str = ""
    osv_download_token: str = ""
    # Credentials for `osv-mirror`, which uploads the zips to the mirror (e.g. a Nexus raw hosted repository).
    # Where `osv-mirror` and `osv-upload` put the OSV zips: a Nexus raw (hosted) or Artifactory generic repository,
    # e.g. https://nexus.example.com/repository/osv/. The same address is the internal servers' osv_download_url.
    osv_upload_url: str = ""
    osv_upload_username: str = ""
    osv_upload_password: str = ""
    osv_upload_token: str = ""
    # Extra CA (PEM) for the mirror only. SBOMINATOR_CA_BUNDLE covers every outgoing connection.
    osv_download_ca_bundle: str = ""
    osv_max_age_hours: int = 24
    # With osv_source = "local": how often the worker asks the download address whether the OSV files changed,
    # and imports the ones that did. 0 = never; run `sbominator osv-sync` yourself (cron, CronJob).
    osv_sync_interval_hours: int = 6
    # Block versions with a known vulnerability at or above this severity: LOW, MODERATE, HIGH or CRITICAL.
    # Empty = only report vulnerabilities, never block on them.
    block_on_severity: str = ""
    # Block versions with a known vulnerability whose CVSS base score is at least this (0.1-10.0), e.g. 9.0.
    # Empty = off. Can be combined with block_on_severity: either one blocks.
    block_on_cvss: float | None = None
    # Licence policy (ADR 0011): when true, a dependency passes only if every licence it names is approved on the
    # Licences page, for all projects or its project path. Off: licences are only shown and recorded.
    licence_policy: bool = False
    # POST /api/v1/check without an API key, e.g. for developers checking an SBOM from their own machine.
    # It stores nothing. Set to true to require a key, as for every other endpoint.
    check_requires_key: bool = False
    # Calls to /check without a key, per minute and IP address, shared by every API instance. 0 = no limit.
    anonymous_check_per_minute: int = 60
    # Prometheus metrics on the API's /metrics. With a token set, scrapes must send it as a bearer token.
    metrics_enabled: bool = True
    metrics_token: str = ""
    # PEM file with internal CAs to trust for every outgoing connection (SSO, Keycloak, LDAP, OSV mirror,
    # webhooks, email), in addition to the public ones.
    ca_bundle: str = ""

    # Single sign-on with OpenID Connect (Entra ID, Okta, Keycloak, Google, ...). Turned on by setting the issuer.
    oidc_issuer: str = ""  # e.g. https://login.microsoftonline.com/<tenant>/v2.0
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid profile email"
    # Claims to read. Entra ID sends group object ids in "groups" (or app roles in "roles").
    oidc_username_claim: str = "preferred_username"
    oidc_groups_claim: str = "groups"
    # Who gets which role is set by administrators on the admin page as group links (group -> role). This list is
    # the way in for a fresh install: members of these groups become administrators even without a link.
    sso_admin_groups: str = ""
    oidc_button_label: str = "Sign in with SSO"
    # Go straight to single sign-on instead of showing the sign-in page, e.g. when Keycloak signs Windows users in
    # with Kerberos (smart card) without asking. Username/password sign-in, for root, is at /login/local.
    sso_auto_redirect: bool = False
    # Normally worked out from the request (https://<host>/login/oidc/callback); set it if a proxy hides the host.
    oidc_redirect_uri: str = ""
    # Sign out at the provider (Keycloak, Entra ID, AD FS) too when someone signs out of SBOMinator, so the next
    # "Sign in with SSO" asks who you are. Register https://<host>/login?signed_out=1 as a post-logout redirect URI.
    oidc_logout: bool = True
    # Username/password sign-in. Turn off once SSO works (keep one local owner for emergencies if you like:
    # it still works from the CLI-created account when this is true).
    local_login: bool = True
    # The root account (like GitLab's root) is created on first start when there are no users yet. It is an
    # owner and administrator, needs no group, and can sign in with its password even when
    # SBOMINATOR_LOCAL_LOGIN=false, so you can always get in. Set false to lock it out too.
    root_login: bool = True
    # Password for the root account created on first start. Empty: root has none until `cli set-password root`.
    initial_root_password: str = ""

    # Group sync: read group membership straight from the directory, at sign-in and every
    # group_sync_interval_minutes, so roles follow the directory and people who left are blocked without
    # waiting for them to sign in. "" = only use the groups in the sign-in token.
    group_sync: str = ""  # "" | keycloak | ldap
    group_sync_interval_minutes: int = 60
    # Keycloak: uses the OIDC client's service account (client credentials). Give it the realm-management
    # roles view-users and query-groups. Worked out from the issuer when empty.
    keycloak_admin_url: str = ""  # e.g. https://sso.example.com/admin/realms/acme
    # Active Directory or another LDAP server.
    ldap_url: str = ""  # ldaps://dc1.example.com:636
    ldap_bind_dn: str = ""
    ldap_bind_password: str = ""
    ldap_user_base: str = ""  # OU=Users,DC=example,DC=com
    ldap_group_base: str = ""  # nested groups are only followed inside this base
    ldap_username_attribute: str = "sAMAccountName"  # must equal the SSO username (or userPrincipalName)
    ldap_user_filter: str = "(objectClass=person)"
    ldap_active_directory: bool = True  # nested groups and disabled accounts (userAccountControl)
    ldap_start_tls: bool = False
    ldap_ca_bundle: str = ""

    # Notifications to owners (rules are set up on the Admin page and on owners' Account page).
    public_url: str = ""  # e.g. https://sbominator.example.com, for links in notifications
    smtp_host: str = ""  # email notifications need this
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""  # e.g. SBOMinator <sbominator@example.com>
    smtp_security: str = "starttls"  # starttls | ssl | none
    notification_retention_days: int = 30
    # Forget the per-dependency history of SBOMs older than this many days (the summary rows stay).
    # Empty = keep it forever.
    history_retention_days: int | None = None

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @staticmethod
    def _list(raw: str) -> set[str]:
        return {x.strip() for x in raw.split(",") if x.strip()}

    @property
    def sso_admin_set(self) -> set[str]:
        return self._list(self.sso_admin_groups)

    @property
    def secure_cookies(self) -> bool:
        return not self.dev_mode

    def validate_for_startup(self) -> None:
        if self.oidc_issuer and not self.oidc_client_id:
            raise RuntimeError("SBOMINATOR_OIDC_CLIENT_ID is required when SBOMINATOR_OIDC_ISSUER is set")
        if self.smtp_security not in ("starttls", "ssl", "none"):
            raise RuntimeError("SBOMINATOR_SMTP_SECURITY must be starttls, ssl or none")
        if self.group_sync not in ("", "keycloak", "ldap"):
            raise RuntimeError("SBOMINATOR_GROUP_SYNC must be empty, keycloak or ldap")
        if self.group_sync == "keycloak" and not (self.oidc_enabled and self.oidc_client_secret):
            raise RuntimeError("SBOMINATOR_GROUP_SYNC=keycloak needs the OIDC client id and secret (service account)")
        if self.group_sync == "ldap" and not (self.ldap_url and self.ldap_user_base):
            raise RuntimeError("SBOMINATOR_GROUP_SYNC=ldap needs SBOMINATOR_LDAP_URL and SBOMINATOR_LDAP_USER_BASE")
        if self.sso_auto_redirect and not self.oidc_enabled:
            raise RuntimeError("SBOMINATOR_SSO_AUTO_REDIRECT=true needs SSO (SBOMINATOR_OIDC_ISSUER)")
        if not self.local_login and not self.oidc_enabled:
            raise RuntimeError("SBOMINATOR_LOCAL_LOGIN=false needs SSO (SBOMINATOR_OIDC_ISSUER) or nobody can sign in")
        if self.ingest not in ("queue", "inline"):
            raise RuntimeError("SBOMINATOR_INGEST must be queue or inline")
        if self.osv_source not in ("api", "local"):
            raise RuntimeError("SBOMINATOR_OSV_SOURCE must be api or local")
        if self.block_on_severity.strip().upper() not in ("", "LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"):
            raise RuntimeError("SBOMINATOR_BLOCK_ON_SEVERITY must be empty, LOW, MODERATE, HIGH or CRITICAL")
        if self.block_on_cvss is not None and not 0 < self.block_on_cvss <= 10:
            raise RuntimeError("SBOMINATOR_BLOCK_ON_CVSS must be empty or a score from 0.1 to 10.0")
        weak = not self.secret_key or len(self.secret_key) < 32 or self.secret_key.lower().startswith("change-me")
        if weak and not self.dev_mode:
            raise RuntimeError(
                "SBOMINATOR_SECRET_KEY must be set to a random value of at least 32 characters "
                "(or set SBOMINATOR_DEV_MODE=true for local development)."
            )

    @property
    def internal_prefixes(self) -> list[str]:
        return [p.strip().lower() for p in self.internal_purl_prefixes.split(",") if p.strip()]


@lru_cache
def get_settings() -> Settings:
    secrets = os.environ.get("SBOMINATOR_SECRETS_DIR", "").strip() or DEFAULT_SECRETS_DIR
    return Settings(_secrets_dir=secrets) if Path(secrets).is_dir() else Settings()

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SBOMINATOR_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator"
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
    osv_upload_username: str = ""
    osv_upload_password: str = ""
    osv_upload_token: str = ""
    # CA bundle (PEM) for a mirror signed by an internal CA. Empty = the system/certifi defaults.
    osv_download_ca_bundle: str = ""
    osv_max_age_hours: int = 24
    # Block versions with a known vulnerability at or above this severity: LOW, MODERATE, HIGH or CRITICAL.
    # Empty = only report vulnerabilities, never block on them.
    block_on_severity: str = ""

    @property
    def secure_cookies(self) -> bool:
        return not self.dev_mode

    def validate_for_startup(self) -> None:
        if self.osv_source not in ("api", "local"):
            raise RuntimeError("SBOMINATOR_OSV_SOURCE must be api or local")
        if self.block_on_severity.strip().upper() not in ("", "LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"):
            raise RuntimeError("SBOMINATOR_BLOCK_ON_SEVERITY must be empty, LOW, MODERATE, HIGH or CRITICAL")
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
    return Settings()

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

    @property
    def secure_cookies(self) -> bool:
        return not self.dev_mode

    def validate_for_startup(self) -> None:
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

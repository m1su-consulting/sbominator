from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SBOMINATOR_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator"
    secret_key: str = "change-me"
    # Comma separated purl prefixes treated as in-house code, e.g. "pkg:npm/@acme/,pkg:maven/se.acme"
    internal_purl_prefixes: str = ""
    max_sbom_bytes: int = 50 * 1024 * 1024

    @property
    def internal_prefixes(self) -> list[str]:
        return [p.strip().lower() for p in self.internal_purl_prefixes.split(",") if p.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

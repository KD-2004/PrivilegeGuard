"""PrivilegeGuard configuration settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "privilegeguard"
    environment: str = "development"

    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_user: str = "identityforge"
    postgres_password: str = "NexoraPostgres2026!"
    postgres_db: str = "identityforge"
    database_url: str | None = None

    openbao_addr: str = "http://localhost:8200"
    openbao_token: str = "NexoraOpenBaoDevToken2026!"

    jumpserver_url: str = "http://localhost:8083"
    jumpserver_token: str = "NexoraJumpServerApiToken2026!"

    glpi_url: str = "http://localhost:8082"
    glpi_client_id: str = "nexora-glpi-client"
    glpi_client_secret: str = "NexoraGlpiClientSecret2026!"
    glpi_username: str = "glpi"
    glpi_password: str = "glpi"

    wazuh_api_url: str = "https://localhost:55000"
    wazuh_api_user: str = "wazuh-wui"
    wazuh_api_password: str = "NexoraWazuh2026!"

    identityforge_jwt_secret: str = "NexoraLocalJwtSigningKey_MustBeAtLeast32BytesLong!"
    identityforge_webhook_secret: str = "NexoraInterServiceWebhookHmacSecret_2026!"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()

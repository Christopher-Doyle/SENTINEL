"""Typed configuration loaded from environment variables (spec section 11)."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

VERSION = "1.0.0"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["development", "demo", "test", "production"] = "development"
    app_host: str = "127.0.0.1"
    app_port: int = Field(default=8740, ge=1, le=65535)
    database_url: str = "postgresql+psycopg://sentinel_app:change-me@127.0.0.1:5433/sentinel"
    migration_database_url: str | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    demo_mode: bool = True
    data_dir: Path = Path("./data")
    # Folder offered for "import a local file" (read-only use). Defaults to <data_dir>/imports.
    local_imports_dir: Path | None = None
    retention_days: int = Field(default=30, ge=1, le=3650)

    # Authentication: single-owner local session.
    sentinel_access_token: SecretStr | None = None
    session_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    cookie_secure: bool = False
    allowed_hosts: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["127.0.0.1", "localhost", "[::1]"])
    allowed_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # Resource limits (spec algorithm rule 06, threat model "Import attack").
    max_upload_mb: int = Field(default=25, ge=1, le=25)
    max_rows_per_import: int = Field(default=200_000, ge=1, le=1_000_000)
    max_line_bytes: int = Field(default=64 * 1024, ge=1024, le=1024 * 1024)
    batch_size: int = Field(default=500, ge=1, le=500)
    max_queue_events: int = Field(default=10_000, ge=500, le=100_000)
    max_pending_imports: int = Field(default=4, ge=1, le=32)
    max_stored_events: int = Field(default=2_000_000, ge=1000)
    max_sse_clients: int = Field(default=16, ge=1, le=256)
    build_sha: str = "dev"

    @field_validator("allowed_hosts", "allowed_origins", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @property
    def imports_dir(self) -> Path:
        return self.local_imports_dir if self.local_imports_dir is not None else self.data_dir / "imports"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def is_loopback(self) -> bool:
        if self.app_host == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.app_host).is_loopback
        except ValueError:
            return False

    @property
    def queue_batches(self) -> int:
        return max(1, self.max_queue_events // self.batch_size)

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()

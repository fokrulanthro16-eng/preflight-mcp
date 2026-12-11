"""Configuration settings for preflight-mcp."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE) if ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "preflight-mcp"
    APP_VERSION: str = "1.0.0"
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"
    NEXT_PUBLIC_API_URL: str = "http://localhost:8000"

    WELLKNOWN_BASE_URL: str = "https://wellknown.network"
    WELLKNOWN_API_KEY: str = ""
    WELLKNOWN_WEBHOOK_SECRET: str = ""

    SANDCOVERY_BASE_URL: str = "https://www.sandcovery.com"
    SANDCOVERY_API_KEY: str = ""
    SANDCOVERY_DEFAULT_SLUG: str = "sandcovery/2x4:cheapest"
    SANDCOVERY_DEFAULT_TTL: int = 120

    GEMINI_API_KEY: str = ""

    @field_validator(
        "ALLOWED_ORIGINS",
        "WELLKNOWN_BASE_URL",
        "WELLKNOWN_API_KEY",
        "WELLKNOWN_WEBHOOK_SECRET",
        "SANDCOVERY_BASE_URL",
        "SANDCOVERY_API_KEY",
        "SANDCOVERY_DEFAULT_SLUG",
        "GEMINI_API_KEY",
        mode="before",
    )
    @classmethod
    def _strip_env_whitespace(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @property
    def allowed_origins_list(self) -> list[str]:
        origins = [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]
        return origins or ["http://localhost:3000", "http://127.0.0.1:3000"]

    @property
    def ledger_db_path(self) -> Path:
        """Return writable SQLite WAL path, falling back to /tmp if project dir is read-only."""
        preferred_dir = BACKEND_DIR / "data"
        try:
            preferred_dir.mkdir(parents=True, exist_ok=True)
            probe = preferred_dir / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return preferred_dir / "preflight_audit.db"
        except OSError:
            fallback_dir = Path("/tmp") if os.name != "nt" else Path(tempfile.gettempdir())
            fallback_dir.mkdir(parents=True, exist_ok=True)
            return fallback_dir / "preflight_audit.db"


settings = Settings()

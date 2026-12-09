"""Configuration shared by the API and persistence layer."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")


def data_directory() -> Path:
    configured = os.environ.get("MANIFESTGUARD_DATA_DIR")
    return Path(configured) if configured else Path(__file__).resolve().parent / "data"


@dataclass(frozen=True)
class Settings:
    production: bool
    access_token: str
    allowed_origins: tuple[str, ...]
    retention_days: int

    @classmethod
    def from_environment(cls) -> Settings:
        mode = os.getenv("MANIFESTGUARD_MODE", "development")
        if mode not in {"development", "production"}:
            raise ValueError("MANIFESTGUARD_MODE must be development or production")
        production = mode == "production"
        token = os.getenv("MANIFESTGUARD_ACCESS_TOKEN", "")
        if (production or token) and not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
            raise ValueError("Configure MANIFESTGUARD_ACCESS_TOKEN with a strong URL-safe secret of at least 32 characters")
        origins = tuple(filter(None, (
            origin.strip().rstrip("/") for origin in os.getenv(
                "ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173",
            ).split(",")
        )))
        if production:
            if not os.getenv("MANIFESTGUARD_DATA_DIR") or not data_directory().is_absolute():
                raise ValueError("Set MANIFESTGUARD_DATA_DIR to an absolute path on a persistent disk")
            if not origins or any(not _is_https_origin(origin) for origin in origins):
                raise ValueError("ALLOWED_ORIGINS must contain explicit HTTPS origins in production")
        days = int(os.getenv("MANIFESTGUARD_RETENTION_DAYS", "30" if production else "0"))
        if days < 0 or (production and days == 0):
            raise ValueError("MANIFESTGUARD_RETENTION_DAYS must be positive in production")
        return cls(production, token, origins, days)


def _is_https_origin(value: str) -> bool:
    if not value.startswith("https://") or "*" in value:
        return False
    url = urlsplit(value)
    return bool(url.hostname and not (url.username or url.password or url.path or url.query or url.fragment))

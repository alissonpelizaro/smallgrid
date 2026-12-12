"""Settings from environment variables. Every setting has a safe default for local use."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Settings:
    db_path: Path = Path("community.db")
    data_dir: Path = Path("data")
    exposure_provider: str = "internetdb"  # internetdb | shodan | demo | none
    shodan_api_key: str = ""
    trusted_proxy_hops: int = 0  # reverse proxies in front of the app that append X-Forwarded-For
    base_url: str = "http://localhost:8000"
    check_cooldown: float = 600.0  # seconds between exposure checks per utility
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "SmallGrid <no-reply@localhost>"

    @property
    def demo(self) -> bool:
        return self.exposure_provider == "demo"

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ.get
        return cls(
            db_path=Path(env("SMALLGRID_DB", "community.db")),
            data_dir=Path(env("SMALLGRID_DATA_DIR", "data")),
            exposure_provider=env("SMALLGRID_EXPOSURE_PROVIDER", "internetdb"),
            shodan_api_key=env("SHODAN_API_KEY", ""),
            trusted_proxy_hops=int(env("SMALLGRID_TRUSTED_PROXY_HOPS", "0")),
            base_url=env("SMALLGRID_BASE_URL", "http://localhost:8000").rstrip("/"),
            check_cooldown=float(env("SMALLGRID_CHECK_COOLDOWN", "600")),
            smtp_host=env("SMTP_HOST", ""),
            smtp_port=int(env("SMTP_PORT", "587")),
            smtp_user=env("SMTP_USER", ""),
            smtp_password=env("SMTP_PASSWORD", ""),
            smtp_from=env("SMTP_FROM", "SmallGrid <no-reply@localhost>"),
        )

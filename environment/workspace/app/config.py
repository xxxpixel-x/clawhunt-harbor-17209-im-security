"""Runtime configuration for the Enterprise IM service."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


def _default_data_dir() -> Path:
    return Path(os.environ.get("IM_DATA_DIR", "/tmp/enterprise_im_data"))


@dataclass
class Settings:
    """Application settings loaded from environment variables."""

    db_path: str = field(
        default_factory=lambda: os.environ.get(
            "IM_DB_PATH", str(_default_data_dir() / "im.sqlite3")
        )
    )
    storage_dir: str = field(
        default_factory=lambda: os.environ.get(
            "IM_STORAGE_DIR", str(_default_data_dir() / "attachments")
        )
    )
    # Baseline deliberately uses a static HS256 secret (to be replaced with RS256 kid rotation).
    jwt_secret: str = field(
        default_factory=lambda: os.environ.get(
            "IM_JWT_SECRET", "legacy-static-hs256-dev-key"
        )
    )
    attachment_signing_secret: str = field(
        default_factory=lambda: os.environ.get(
            "IM_ATTACHMENT_SIGNING_SECRET", "local-attachment-hmac-dev-key"
        )
    )
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 86400
    signed_url_ttl_seconds: int = 300
    max_preview_redirects: int = 3
    preview_dns_resolver: Callable[[str], list[str]] | None = None
    preview_http_transport: Callable[..., dict[str, Any]] | None = None

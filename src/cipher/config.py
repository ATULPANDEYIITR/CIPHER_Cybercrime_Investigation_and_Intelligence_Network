"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _as_bool(value: str | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True, slots=True)
class Settings:
    database_path: str = "data/cipher.db"
    database_url: str | None = None
    api_token: str = ""
    audit_hmac_key: str = ""
    enable_docs: bool = False
    auth_mode: str = "token"
    session_ttl_minutes: int = 720

    def __post_init__(self) -> None:
        if self.auth_mode not in {"token", "identity"}:
            raise ValueError("CIPHER_AUTH_MODE must be 'token' or 'identity'")
        if self.database_url and not self.database_url.startswith(
            ("postgres://", "postgresql://")
        ):
            raise ValueError("CIPHER_DATABASE_URL must use postgres:// or postgresql://")
        if not 15 <= self.session_ttl_minutes <= 1440:
            raise ValueError("CIPHER_SESSION_TTL_MINUTES must be between 15 and 1440")

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            database_path=os.getenv("CIPHER_DATABASE_PATH", "data/cipher.db"),
            database_url=os.getenv("CIPHER_DATABASE_URL", "").strip() or None,
            api_token=os.getenv("CIPHER_API_TOKEN", ""),
            audit_hmac_key=os.getenv("CIPHER_AUDIT_HMAC_KEY", ""),
            enable_docs=_as_bool(os.getenv("CIPHER_ENABLE_DOCS"), default=False),
            auth_mode=os.getenv("CIPHER_AUTH_MODE", "token").strip().lower(),
            session_ttl_minutes=int(os.getenv("CIPHER_SESSION_TTL_MINUTES", "720")),
        )

    @property
    def is_security_configured(self) -> bool:
        if len(self.audit_hmac_key.encode("utf-8")) < 32:
            return False
        if self.auth_mode == "identity":
            return True
        return len(self.api_token.encode("utf-8")) >= 32 and self.api_token != self.audit_hmac_key

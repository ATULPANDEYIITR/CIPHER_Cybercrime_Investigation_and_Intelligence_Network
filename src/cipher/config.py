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
    api_token: str = ""
    audit_hmac_key: str = ""
    enable_docs: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_path=os.getenv("CIPHER_DATABASE_PATH", "data/cipher.db"),
            api_token=os.getenv("CIPHER_API_TOKEN", ""),
            audit_hmac_key=os.getenv("CIPHER_AUDIT_HMAC_KEY", ""),
            enable_docs=_as_bool(os.getenv("CIPHER_ENABLE_DOCS"), default=False),
        )

    @property
    def is_security_configured(self) -> bool:
        return (
            len(self.api_token.encode("utf-8")) >= 32
            and len(self.audit_hmac_key.encode("utf-8")) >= 32
            and self.api_token != self.audit_hmac_key
        )

"""Authentication and tamper-evident custody event hashing."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable
from typing import Any

from fastapi import Header, HTTPException, status


EVENT_HASH_FIELDS = (
    "event_id",
    "evidence_id",
    "sequence_no",
    "action",
    "actor",
    "from_custodian",
    "to_custodian",
    "note",
    "occurred_at",
    "previous_hash",
)


def require_api_key(api_token: str, audit_hmac_key: str) -> Callable[..., None]:
    """Return a FastAPI dependency that requires a configured bearer token."""

    def dependency(authorization: str | None = Header(default=None)) -> None:
        if (
            len(api_token.encode("utf-8")) < 32
            or len(audit_hmac_key.encode("utf-8")) < 32
            or api_token == audit_hmac_key
        ):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Service security is not configured",
            )
        if not authorization:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        scheme, separator, supplied = authorization.partition(" ")
        if (
            not separator
            or scheme.lower() != "bearer"
            or not hmac.compare_digest(supplied.strip(), api_token)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    return dependency


def canonical_event(event: dict[str, Any]) -> bytes:
    """Serialize only the defined immutable custody fields deterministically."""
    payload = {field: event[field] for field in EVENT_HASH_FIELDS}
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def custody_event_hash(event: dict[str, Any], key: str) -> str:
    """Create an HMAC-SHA256 digest for one custody event."""
    return hmac.new(key.encode("utf-8"), canonical_event(event), hashlib.sha256).hexdigest()

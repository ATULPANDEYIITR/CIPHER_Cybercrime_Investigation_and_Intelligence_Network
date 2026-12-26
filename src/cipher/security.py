"""Authentication, immutable evidence fingerprints, and custody event hashing."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable
from typing import Any

from fastapi import Header, HTTPException, status

LEGACY_EVENT_HASH_FIELDS = (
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
EVIDENCE_FINGERPRINT_FIELDS = (
    "id",
    "case_id",
    "reference",
    "description",
    "submitted_by",
    "initial_custodian",
    "acquired_at",
    "sha256_digest",
    "size_bytes",
    "media_type",
    "created_at",
)
EVENT_HASH_FIELDS = (*LEGACY_EVENT_HASH_FIELDS, "evidence_fingerprint")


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


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def evidence_record_fingerprint(record: dict[str, Any]) -> str:
    """Return a stable SHA-256 fingerprint for immutable evidence metadata."""
    payload = {field: record[field] for field in EVIDENCE_FINGERPRINT_FIELDS}
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def canonical_event(event: dict[str, Any]) -> bytes:
    """Serialize the current immutable custody event fields deterministically."""
    payload = {field: event[field] for field in EVENT_HASH_FIELDS}
    return _canonical_json(payload)


def custody_event_hash(event: dict[str, Any], key: str) -> str:
    """Create an HMAC-SHA256 digest for a v2 custody event."""
    return hmac.new(key.encode("utf-8"), canonical_event(event), hashlib.sha256).hexdigest()


def legacy_custody_event_hash(event: dict[str, Any], key: str) -> str:
    """Verify v1 events during the one-time database migration."""
    payload = {field: event[field] for field in LEGACY_EVENT_HASH_FIELDS}
    return hmac.new(key.encode("utf-8"), _canonical_json(payload), hashlib.sha256).hexdigest()


AUDIT_EVENT_HASH_FIELDS = (
    "sequence_no",
    "actor_user_id",
    "actor_label",
    "action",
    "resource_type",
    "resource_id",
    "details_json",
    "occurred_at",
    "previous_hash",
)


def audit_event_hash(event: dict[str, Any], key: str) -> str:
    """Return an HMAC-SHA256 digest for an application audit event."""
    payload = {field: event[field] for field in AUDIT_EVENT_HASH_FIELDS}
    return hmac.new(key.encode("utf-8"), _canonical_json(payload), hashlib.sha256).hexdigest()

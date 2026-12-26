"""Validated request and response models."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

REFERENCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
MEDIA_TYPE_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*$"
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CaseCreate(StrictModel):
    reference: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=3, max_length=160)
    incident_type: str = Field(min_length=3, max_length=80)
    summary: str = Field(default="", max_length=4000)
    priority: Literal["LOW", "NORMAL", "HIGH", "CRITICAL"] = "NORMAL"

    @field_validator("reference")
    @classmethod
    def validate_reference(cls, value: str) -> str:
        if not REFERENCE_PATTERN.fullmatch(value):
            raise ValueError("Use 3-64 letters, numbers, dots, underscores, slashes or hyphens")
        return value.upper()


class CaseUpdate(StrictModel):
    title: str | None = Field(default=None, min_length=3, max_length=160)
    incident_type: str | None = Field(default=None, min_length=3, max_length=80)
    summary: str | None = Field(default=None, max_length=4000)
    priority: Literal["LOW", "NORMAL", "HIGH", "CRITICAL"] | None = None
    status: Literal["OPEN", "UNDER_REVIEW", "CLOSED"] | None = None


class CaseResponse(StrictModel):
    id: str
    reference: str
    title: str
    incident_type: str
    summary: str
    status: str
    priority: str
    created_at: datetime
    updated_at: datetime


class EvidenceCreate(StrictModel):
    reference: str = Field(min_length=3, max_length=64)
    description: str = Field(min_length=3, max_length=1000)
    submitted_by: str = Field(min_length=2, max_length=120)
    initial_custodian: str = Field(min_length=2, max_length=120)
    acquired_at: datetime
    sha256_digest: str = Field(min_length=64, max_length=64)
    size_bytes: int = Field(ge=0, le=2**63 - 1)
    media_type: str = Field(min_length=3, max_length=127)

    @field_validator("reference")
    @classmethod
    def validate_reference(cls, value: str) -> str:
        if not REFERENCE_PATTERN.fullmatch(value):
            raise ValueError("Invalid evidence reference format")
        return value.upper()

    @field_validator("sha256_digest")
    @classmethod
    def validate_digest(cls, value: str) -> str:
        if not SHA256_PATTERN.fullmatch(value):
            raise ValueError("SHA-256 digest must contain exactly 64 hexadecimal characters")
        return value.lower()

    @field_validator("media_type")
    @classmethod
    def validate_media_type(cls, value: str) -> str:
        if not MEDIA_TYPE_PATTERN.fullmatch(value):
            raise ValueError("Media type must use type/subtype format")
        return value.lower()

    @field_validator("acquired_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("acquired_at must include a timezone")
        return value.astimezone(UTC)


class EvidenceResponse(StrictModel):
    id: str
    case_id: str
    reference: str
    description: str
    submitted_by: str
    initial_custodian: str
    acquired_at: datetime
    sha256_digest: str
    size_bytes: int
    media_type: str
    created_at: datetime


class CustodyTransferCreate(StrictModel):
    from_custodian: str = Field(min_length=2, max_length=120)
    to_custodian: str = Field(min_length=2, max_length=120)
    actor: str = Field(min_length=2, max_length=120)
    note: str = Field(default="", max_length=2000)
    occurred_at: datetime | None = None

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value.astimezone(UTC)


class CustodyEventResponse(StrictModel):
    event_id: str
    evidence_id: str
    sequence_no: int
    action: str
    actor: str
    from_custodian: str | None
    to_custodian: str
    note: str
    occurred_at: datetime
    previous_hash: str | None
    evidence_fingerprint: str
    event_hash: str


class CustodyChainResponse(StrictModel):
    evidence_id: str
    chain_valid: bool
    current_custodian: str | None
    events: list[CustodyEventResponse]



class LoginRequest(StrictModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        from .identity import normalize_email

        return normalize_email(value)


class UserCreate(StrictModel):
    email: str = Field(min_length=5, max_length=254)
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)
    role: Literal["ADMIN", "INVESTIGATOR", "REVIEWER", "AUDITOR"] = "INVESTIGATOR"

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        from .identity import normalize_email

        return normalize_email(value)


class UserUpdate(StrictModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=120)
    password: str | None = Field(default=None, min_length=12, max_length=128)
    role: Literal["ADMIN", "INVESTIGATOR", "REVIEWER", "AUDITOR"] | None = None
    is_active: bool | None = None


class UserResponse(StrictModel):
    id: str
    email: str
    display_name: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class LoginResponse(StrictModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_at: datetime
    user: UserResponse


class AuditEventResponse(StrictModel):
    sequence_no: int
    actor_user_id: str | None
    actor_label: str
    action: str
    resource_type: str
    resource_id: str | None
    details: dict[str, object]
    occurred_at: datetime
    previous_hash: str | None
    event_hash: str

"""Investigator accounts, short-lived sessions, authorization roles, and audit history."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from .errors import Conflict, IntegrityFailure, NotFound
from .security import audit_event_hash

EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ROLES = frozenset({"ADMIN", "INVESTIGATOR", "REVIEWER", "AUDITOR"})
SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
LOGIN_FAILURE_LIMIT = 5
LOGIN_WINDOW_MINUTES = 15
DUMMY_PASSWORD_HASH = (
    "scrypt$16384$8$1$1d2c3b4a5968778695a4b3c2d1e0f102$"
    "0ae49802358a6e1c0545d72bd840fe03470cc65c695b7522945ccbdc70997c9a"
    "c0a489ae8344708a1dcab509650bf8e8e6542b8f4ac52f0e54bcdc0ca1ff2dc0"
)


def utc_timestamp(value: datetime | None = None) -> str:
    current = value or datetime.now(UTC)
    return current.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_email(email: str) -> str:
    normalized = email.strip().casefold()
    if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
        raise ValueError("A valid email address is required")
    return normalized


def hash_password(password: str) -> str:
    if len(password) < 12 or len(password) > 128 or not password.strip():
        raise ValueError("Password must contain 12-128 characters and cannot be whitespace only")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=64 * 1024 * 1024,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n_value, r_value, p_value, salt_hex, digest_hex = encoded.split("$")
        if (
            algorithm != "scrypt"
            or int(n_value) != SCRYPT_N
            or int(r_value) != SCRYPT_R
            or int(p_value) != SCRYPT_P
        ):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        if len(salt) != 16 or len(expected) != SCRYPT_DKLEN:
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=SCRYPT_DKLEN,
            maxmem=64 * 1024 * 1024,
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def login_attempt_key(email: str, remote_host: str, audit_hmac_key: str) -> str:
    payload = f"{normalize_email(email)}\x00{remote_host[:128]}".encode("utf-8")
    return hmac.new(audit_hmac_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class Principal:
    user_id: str | None
    email: str
    display_name: str
    role: str
    session_id: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "id": self.user_id,
            "email": self.email,
            "display_name": self.display_name,
            "role": self.role,
        }


AUDIT_HASH_FIELDS = (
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


def append_audit_event(
    connection,
    audit_hmac_key: str,
    *,
    actor_user_id: str | None,
    actor_label: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one HMAC-linked audit event inside the caller's transaction.

    Verify the existing chain before extending it. The linear verification cost is
    deliberate: a compromised/tampered history must not be silently extended.
    """
    history = connection.execute(
        "SELECT * FROM audit_events ORDER BY sequence_no"
    ).fetchall()
    prior_hash: str | None = None
    for expected_sequence, row in enumerate(history, start=1):
        existing = dict(row)
        expected_hash = audit_event_hash(existing, audit_hmac_key)
        if (
            existing["sequence_no"] != expected_sequence
            or existing["previous_hash"] != prior_hash
            or not hmac.compare_digest(existing["event_hash"], expected_hash)
        ):
            raise IntegrityFailure("Application audit history failed integrity verification")
        prior_hash = existing["event_hash"]
    previous = history[-1] if history else None
    event = {
        "sequence_no": (previous["sequence_no"] + 1) if previous else 1,
        "actor_user_id": actor_user_id,
        "actor_label": actor_label[:160],
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details_json": json.dumps(
            details or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ),
        "occurred_at": utc_timestamp(),
        "previous_hash": previous["event_hash"] if previous else None,
    }
    event["event_hash"] = audit_event_hash(event, audit_hmac_key)
    fields = [*AUDIT_HASH_FIELDS, "event_hash"]
    connection.execute(
        f"INSERT INTO audit_events ({', '.join(fields)}) "
        f"VALUES ({', '.join('?' for _ in fields)})",
        [event[field] for field in fields],
    )
    return event


class IdentityStore:
    """Persistence operations for identities, sessions, login throttling, and audit records."""

    def __init__(self, database, audit_hmac_key: str) -> None:
        self.database = database
        self.audit_hmac_key = audit_hmac_key

    @staticmethod
    def _public_user(row) -> dict[str, Any]:
        value = dict(row)
        value.pop("password_hash", None)
        value["is_active"] = bool(value["is_active"])
        return value

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        normalized = normalize_email(email)
        connection = self.database.connect()
        try:
            row = connection.execute(
                "SELECT * FROM users WHERE email = ?", (normalized,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            connection.close()

    def get_user(self, user_id: str) -> dict[str, Any]:
        connection = self.database.connect()
        try:
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                raise NotFound("User not found")
            return self._public_user(row)
        finally:
            connection.close()

    def list_users(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        connection = self.database.connect()
        try:
            rows = connection.execute(
                "SELECT * FROM users ORDER BY email LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
            return [self._public_user(row) for row in rows]
        finally:
            connection.close()

    def create_user(
        self,
        *,
        email: str,
        display_name: str,
        password: str,
        role: str,
        actor_user_id: str | None = None,
        actor_label: str = "local-admin-cli",
    ) -> dict[str, Any]:
        normalized = normalize_email(email)
        if role not in ROLES:
            raise ValueError("Unsupported user role")
        if not 2 <= len(display_name.strip()) <= 120:
            raise ValueError("Display name must contain 2-120 characters")
        password_hash = hash_password(password)
        user_id = str(uuid4())
        now = utc_timestamp()
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO users
                    (id, email, display_name, password_hash, role, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
                    (user_id, normalized, display_name.strip(), password_hash, role, now, now),
                )
                append_audit_event(
                    connection,
                    self.audit_hmac_key,
                    actor_user_id=actor_user_id,
                    actor_label=actor_label,
                    action="user.created",
                    resource_type="user",
                    resource_id=user_id,
                    details={"email": normalized, "role": role},
                )
                row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return self._public_user(row)
        except Exception as exc:
            if self.database.is_unique_violation(exc):
                raise Conflict("A user with this email address already exists") from exc
            raise

    def update_user(
        self,
        user_id: str,
        changes: dict[str, Any],
        *,
        actor_user_id: str | None,
        actor_label: str,
    ) -> dict[str, Any]:
        if not changes:
            return self.get_user(user_id)
        allowed = {"display_name", "role", "is_active", "password"}
        if not set(changes).issubset(allowed):
            raise ValueError("Unsupported user field")
        if "role" in changes and changes["role"] not in ROLES:
            raise ValueError("Unsupported user role")
        if "display_name" in changes and not 2 <= len(changes["display_name"].strip()) <= 120:
            raise ValueError("Display name must contain 2-120 characters")
        if "password" in changes:
            changes["password_hash"] = hash_password(changes.pop("password"))
        if "display_name" in changes:
            changes["display_name"] = changes["display_name"].strip()

        with self.database.transaction() as connection:
            current = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if current is None:
                raise NotFound("User not found")
            current_user = dict(current)
            next_role = changes.get("role", current_user["role"])
            next_active = changes.get("is_active", bool(current_user["is_active"]))
            if actor_user_id == user_id and (not next_active or next_role != "ADMIN"):
                raise Conflict("You cannot disable or demote your own account")
            if current_user["role"] == "ADMIN" and current_user["is_active"] and (
                next_role != "ADMIN" or not next_active
            ):
                active_admins = connection.execute(
                    "SELECT COUNT(*) AS count FROM users "
                    "WHERE role = 'ADMIN' AND is_active = 1"
                ).fetchone()["count"]
                if active_admins <= 1:
                    raise Conflict("The last active administrator cannot be demoted or disabled")

            assignments = ", ".join(f"{field} = ?" for field in changes)
            values = [*changes.values(), utc_timestamp(), user_id]
            connection.execute(
                f"UPDATE users SET {assignments}, updated_at = ? WHERE id = ?", values
            )
            if changes.get("is_active") is False or "password_hash" in changes:
                connection.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                    (utc_timestamp(), user_id),
                )
            append_audit_event(
                connection,
                self.audit_hmac_key,
                actor_user_id=actor_user_id,
                actor_label=actor_label,
                action="user.updated",
                resource_type="user",
                resource_id=user_id,
                details={"changed_fields": sorted(changes.keys())},
            )
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._public_user(row)

    def create_session(self, user_id: str, ttl_minutes: int) -> tuple[str, str, str]:
        token = secrets.token_urlsafe(32)
        session_id = str(uuid4())
        issued_at = datetime.now(UTC)
        expires_at = utc_timestamp(issued_at + timedelta(minutes=ttl_minutes))
        with self.database.transaction() as connection:
            user = connection.execute(
                "SELECT email, display_name, role, is_active FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user is None or not user["is_active"]:
                raise NotFound("Active user not found")
            connection.execute(
                """INSERT INTO sessions
                (id, user_id, token_hash, issued_at, expires_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, NULL)""",
                (session_id, user_id, token_digest(token), utc_timestamp(issued_at), expires_at),
            )
            append_audit_event(
                connection,
                self.audit_hmac_key,
                actor_user_id=user_id,
                actor_label=user["display_name"],
                action="auth.login",
                resource_type="session",
                resource_id=session_id,
                details={"expires_at": expires_at},
            )
        return token, expires_at, session_id

    def principal_for_token(self, token: str) -> Principal | None:
        connection = self.database.connect()
        try:
            row = connection.execute(
                """SELECT sessions.id AS session_id, sessions.expires_at, sessions.revoked_at,
                          users.id AS user_id, users.email, users.display_name, users.role,
                          users.is_active
                   FROM sessions JOIN users ON users.id = sessions.user_id
                   WHERE sessions.token_hash = ?""",
                (token_digest(token),),
            ).fetchone()
            if (
                row is None
                or row["revoked_at"] is not None
                or row["expires_at"] <= utc_timestamp()
                or not row["is_active"]
            ):
                return None
            return Principal(
                user_id=row["user_id"],
                email=row["email"],
                display_name=row["display_name"],
                role=row["role"],
                session_id=row["session_id"],
            )
        finally:
            connection.close()

    def revoke_session(self, principal: Principal) -> None:
        if not principal.session_id or not principal.user_id:
            return
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (utc_timestamp(), principal.session_id),
            )
            append_audit_event(
                connection,
                self.audit_hmac_key,
                actor_user_id=principal.user_id,
                actor_label=principal.display_name,
                action="auth.logout",
                resource_type="session",
                resource_id=principal.session_id,
            )

    def is_login_limited(self, key_hash: str) -> bool:
        cutoff = utc_timestamp(datetime.now(UTC) - timedelta(minutes=LOGIN_WINDOW_MINUTES))
        connection = self.database.connect()
        try:
            connection.execute(
                "DELETE FROM login_failures WHERE key_hash = ? AND attempted_at < ?",
                (key_hash, cutoff),
            )
            count = connection.execute(
                "SELECT COUNT(*) AS count FROM login_failures "
                "WHERE key_hash = ? AND attempted_at >= ?",
                (key_hash, cutoff),
            ).fetchone()["count"]
            return count >= LOGIN_FAILURE_LIMIT
        finally:
            connection.close()

    def record_login_failure(self, key_hash: str) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO login_failures (key_hash, attempted_at) VALUES (?, ?)",
                (key_hash, utc_timestamp()),
            )

    def clear_login_failures(self, key_hash: str) -> None:
        with self.database.transaction() as connection:
            connection.execute("DELETE FROM login_failures WHERE key_hash = ?", (key_hash,))

    def list_audit_events(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        connection = self.database.connect()
        try:
            rows = connection.execute(
                "SELECT * FROM audit_events ORDER BY sequence_no"
            )
            previous_hash: str | None = None
            verified: list[dict[str, Any]] = []
            for expected_sequence, row in enumerate(rows, start=1):
                event = dict(row)
                expected_hash = audit_event_hash(event, self.audit_hmac_key)
                if (
                    event["sequence_no"] != expected_sequence
                    or event["previous_hash"] != previous_hash
                    or not hmac.compare_digest(event["event_hash"], expected_hash)
                ):
                    raise IntegrityFailure("Application audit history failed integrity verification")
                previous_hash = event["event_hash"]
                event["details"] = json.loads(event.pop("details_json"))
                if offset < expected_sequence <= offset + limit:
                    verified.append(event)
            return verified
        except (json.JSONDecodeError, TypeError) as exc:
            raise IntegrityFailure("Application audit history contains invalid structured data") from exc
        finally:
            connection.close()

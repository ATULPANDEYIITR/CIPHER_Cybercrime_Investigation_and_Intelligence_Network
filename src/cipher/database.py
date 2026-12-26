"""SQLite persistence with transactional, append-only custody events."""

from __future__ import annotations

import hmac
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .errors import Conflict, IntegrityFailure, NotFound
from .identity import append_audit_event
from .security import (
    EVENT_HASH_FIELDS,
    custody_event_hash,
    evidence_record_fingerprint,
    legacy_custody_event_hash,
)

SCHEMA_VERSION = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    reference TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'UNDER_REVIEW', 'CLOSED')),
    priority TEXT NOT NULL CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'CRITICAL')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at DESC);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    reference TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    initial_custodian TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    sha256_digest TEXT NOT NULL CHECK (length(sha256_digest) = 64),
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    media_type TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence(case_id, created_at DESC);
CREATE TABLE IF NOT EXISTS custody_events (
    event_id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
    action TEXT NOT NULL CHECK (action IN ('COLLECTED', 'TRANSFERRED')),
    actor TEXT NOT NULL,
    from_custodian TEXT,
    to_custodian TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    previous_hash TEXT,
    evidence_fingerprint TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    UNIQUE(evidence_id, sequence_no)
);
CREATE INDEX IF NOT EXISTS idx_custody_evidence_sequence
    ON custody_events(evidence_id, sequence_no);
CREATE TRIGGER IF NOT EXISTS evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence records are immutable');
END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence records are immutable');
END;
CREATE TRIGGER IF NOT EXISTS custody_events_no_update
BEFORE UPDATE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS custody_events_no_delete
BEFORE DELETE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody events are append-only');
END;
PRAGMA user_version = 2;
"""


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _datetime_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class Database:
    """Small SQLite repository; every write is committed as one transaction."""

    def __init__(self, path: str, audit_hmac_key: str) -> None:
        if path == ":memory:":
            raise ValueError("CIPHER_DATABASE_PATH must use a file-backed database")
        self.path = str(Path(path).expanduser())
        self.audit_hmac_key = audit_hmac_key

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def initialize(self) -> None:
        database_path = Path(self.path)
        database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = self.connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {version} is newer than supported {SCHEMA_VERSION}"
                )
            if version == 0:
                connection.executescript(SCHEMA)
                version = 2
            elif version == 1:
                self._migrate_v1_to_v2(connection)
                version = 2
            if version == 2:
                connection.executescript(IDENTITY_SCHEMA)
            elif version != SCHEMA_VERSION:
                raise RuntimeError(f"Unsupported database schema version: {version}")
            database_path.chmod(0o600)
        finally:
            connection.close()

    def _verify_legacy_event_rows(self, rows: list[sqlite3.Row]) -> bool:
        """Verify a v1 chain before upgrading its event hashes."""
        previous_hash: str | None = None
        current_custodian: str | None = None
        for expected_sequence, row in enumerate(rows, start=1):
            event = dict(row)
            expected_hash = legacy_custody_event_hash(event, self.audit_hmac_key)
            if (
                event["sequence_no"] != expected_sequence
                or event["previous_hash"] != previous_hash
                or not hmac.compare_digest(event["event_hash"], expected_hash)
            ):
                return False
            if expected_sequence == 1:
                if (
                    event["action"] != "COLLECTED"
                    or event["from_custodian"] is not None
                    or not event["to_custodian"]
                ):
                    return False
            elif (
                event["action"] != "TRANSFERRED"
                or event["from_custodian"] != current_custodian
                or event["to_custodian"] == current_custodian
            ):
                return False
            current_custodian = event["to_custodian"]
            previous_hash = event["event_hash"]
        return bool(rows)

    def _migrate_v1_to_v2(self, connection: sqlite3.Connection) -> None:
        """Bind each evidence record to its custody chain without repairing bad v1 history.

        Existing v1 metadata is fingerprinted as it exists at migration time. This
        cannot prove that metadata was unchanged before the upgrade.
        """
        if len(self.audit_hmac_key.encode("utf-8")) < 32:
            raise RuntimeError(
                "A valid CIPHER_AUDIT_HMAC_KEY is required to migrate custody history"
            )

        connection.execute("BEGIN IMMEDIATE")
        try:
            orphan_count = connection.execute(
                """SELECT COUNT(*) FROM custody_events AS events
                LEFT JOIN evidence ON evidence.id = events.evidence_id
                WHERE evidence.id IS NULL"""
            ).fetchone()[0]
            if orphan_count:
                raise IntegrityFailure("Legacy custody history contains orphaned events")

            evidence_rows = connection.execute("SELECT * FROM evidence ORDER BY id").fetchall()
            migration_updates: list[tuple[str, str | None, str, str]] = []
            for evidence_row in evidence_rows:
                evidence_record = dict(evidence_row)
                rows = connection.execute(
                    "SELECT * FROM custody_events WHERE evidence_id = ? ORDER BY sequence_no",
                    (evidence_record["id"],),
                ).fetchall()
                if not self._verify_legacy_event_rows(rows):
                    raise IntegrityFailure(
                        f"Legacy custody history for evidence {evidence_record['id']} is invalid"
                    )
                initial_event = dict(rows[0])
                if (
                    initial_event["actor"] != evidence_record["submitted_by"]
                    or initial_event["to_custodian"] != evidence_record["initial_custodian"]
                    or initial_event["occurred_at"] != evidence_record["acquired_at"]
                ):
                    raise IntegrityFailure(
                        "Legacy collection event does not match evidence metadata for "
                        f"{evidence_record['id']}"
                    )

                fingerprint = evidence_record_fingerprint(evidence_record)
                previous_hash: str | None = None
                for row in rows:
                    event = dict(row)
                    event["evidence_fingerprint"] = fingerprint
                    event["previous_hash"] = previous_hash
                    event_hash = custody_event_hash(event, self.audit_hmac_key)
                    migration_updates.append(
                        (fingerprint, previous_hash, event_hash, event["event_id"])
                    )
                    previous_hash = event_hash

            connection.execute(
                "ALTER TABLE custody_events ADD COLUMN "
                "evidence_fingerprint TEXT NOT NULL DEFAULT ''"
            )
            connection.execute("DROP TRIGGER IF EXISTS custody_events_no_update")
            connection.execute("DROP TRIGGER IF EXISTS custody_events_no_delete")
            for fingerprint, previous_hash, event_hash, event_id in migration_updates:
                connection.execute(
                    """UPDATE custody_events
                    SET evidence_fingerprint = ?, previous_hash = ?, event_hash = ?
                    WHERE event_id = ?""",
                    (fingerprint, previous_hash, event_hash, event_id),
                )

            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS evidence_no_update
                BEFORE UPDATE ON evidence
                BEGIN
                    SELECT RAISE(ABORT, 'evidence records are immutable');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS evidence_no_delete
                BEFORE DELETE ON evidence
                BEGIN
                    SELECT RAISE(ABORT, 'evidence records are immutable');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS custody_events_no_update
                BEFORE UPDATE ON custody_events
                BEGIN
                    SELECT RAISE(ABORT, 'custody events are append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS custody_events_no_delete
                BEFORE DELETE ON custody_events
                BEGIN
                    SELECT RAISE(ABORT, 'custody events are append-only');
                END"""
            )
            connection.execute("PRAGMA user_version = 2")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def ping(self) -> bool:
        connection = self.connect()
        try:
            connection.execute("SELECT 1").fetchone()
            return True
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def list_cases(self, limit: int, offset: int) -> list[dict[str, Any]]:
        connection = self.connect()
        try:
            rows = connection.execute(
                "SELECT * FROM cases ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def create_case(
        self,
        data: dict[str, Any],
        *,
        actor_user_id: str | None = None,
        actor_label: str = "service-token",
    ) -> dict[str, Any]:
        case_id = str(uuid4())
        now = utc_now()
        try:
            with self.transaction() as connection:
                connection.execute(
                    """INSERT INTO cases
                    (id, reference, title, incident_type, summary, status, priority,
                     created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?)""",
                    (
                        case_id,
                        data["reference"],
                        data["title"],
                        data["incident_type"],
                        data["summary"],
                        data["priority"],
                        now,
                        now,
                    ),
                )
                row = connection.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
                append_audit_event(
                    connection,
                    self.audit_hmac_key,
                    actor_user_id=actor_user_id,
                    actor_label=actor_label,
                    action="case.created",
                    resource_type="case",
                    resource_id=case_id,
                    details={"reference": data["reference"]},
                )
                return dict(row)
        except sqlite3.IntegrityError as exc:
            raise Conflict("A case with this reference already exists") from exc

    def get_case(self, case_id: str) -> dict[str, Any]:
        connection = self.connect()
        try:
            row = connection.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            if row is None:
                raise NotFound("Case not found")
            return dict(row)
        finally:
            connection.close()

    def update_case(
        self,
        case_id: str,
        changes: dict[str, Any],
        *,
        actor_user_id: str | None = None,
        actor_label: str = "service-token",
    ) -> dict[str, Any]:
        if not changes:
            return self.get_case(case_id)
        allowed = {"title", "incident_type", "summary", "priority", "status"}
        if not set(changes).issubset(allowed):
            raise ValueError("Unsupported case field")
        assignments = ", ".join(f"{field} = ?" for field in changes)
        values = [*changes.values(), utc_now(), case_id]
        with self.transaction() as connection:
            cursor = connection.execute(
                f"UPDATE cases SET {assignments}, updated_at = ? WHERE id = ?", values
            )
            if cursor.rowcount == 0:
                raise NotFound("Case not found")
            row = connection.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            append_audit_event(
                connection,
                self.audit_hmac_key,
                actor_user_id=actor_user_id,
                actor_label=actor_label,
                action="case.updated",
                resource_type="case",
                resource_id=case_id,
                details={"changed_fields": sorted(changes.keys())},
            )
            return dict(row)

    def list_evidence(self, case_id: str, limit: int, offset: int) -> list[dict[str, Any]]:
        connection = self.connect()
        try:
            exists = connection.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
            if exists is None:
                raise NotFound("Case not found")
            rows = connection.execute(
                """SELECT * FROM evidence WHERE case_id = ?
                ORDER BY created_at, id LIMIT ? OFFSET ?""",
                (case_id, limit, offset),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def _event_record(
        self,
        *,
        evidence_id: str,
        sequence_no: int,
        action: str,
        actor: str,
        from_custodian: str | None,
        to_custodian: str,
        note: str,
        occurred_at: str,
        previous_hash: str | None,
        evidence_fingerprint: str,
    ) -> dict[str, Any]:
        event = {
            "event_id": str(uuid4()),
            "evidence_id": evidence_id,
            "sequence_no": sequence_no,
            "action": action,
            "actor": actor,
            "from_custodian": from_custodian,
            "to_custodian": to_custodian,
            "note": note,
            "occurred_at": occurred_at,
            "previous_hash": previous_hash,
            "evidence_fingerprint": evidence_fingerprint,
        }
        event["event_hash"] = custody_event_hash(event, self.audit_hmac_key)
        return event

    def create_evidence(
        self,
        case_id: str,
        data: dict[str, Any],
        *,
        actor_user_id: str | None = None,
        actor_label: str = "service-token",
    ) -> dict[str, Any]:
        evidence_id = str(uuid4())
        now = utc_now()
        acquired_at = _datetime_text(data["acquired_at"])
        try:
            with self.transaction() as connection:
                case_exists = connection.execute(
                    "SELECT 1 FROM cases WHERE id = ?", (case_id,)
                ).fetchone()
                if case_exists is None:
                    raise NotFound("Case not found")
                connection.execute(
                    """INSERT INTO evidence
                    (id, case_id, reference, description, submitted_by, initial_custodian,
                     acquired_at, sha256_digest, size_bytes, media_type, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        evidence_id,
                        case_id,
                        data["reference"],
                        data["description"],
                        data["submitted_by"],
                        data["initial_custodian"],
                        acquired_at,
                        data["sha256_digest"],
                        data["size_bytes"],
                        data["media_type"],
                        now,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM evidence WHERE id = ?", (evidence_id,)
                ).fetchone()
                evidence_record = dict(row)
                fingerprint = evidence_record_fingerprint(evidence_record)
                event = self._event_record(
                    evidence_id=evidence_id,
                    sequence_no=1,
                    action="COLLECTED",
                    actor=data["submitted_by"],
                    from_custodian=None,
                    to_custodian=data["initial_custodian"],
                    note="Initial evidence registration",
                    occurred_at=acquired_at,
                    previous_hash=None,
                    evidence_fingerprint=fingerprint,
                )
                self._insert_event(connection, event)
                append_audit_event(
                    connection,
                    self.audit_hmac_key,
                    actor_user_id=actor_user_id,
                    actor_label=actor_label,
                    action="evidence.registered",
                    resource_type="evidence",
                    resource_id=evidence_id,
                    details={
                        "reference": data["reference"],
                        "sha256_digest": data["sha256_digest"],
                        "size_bytes": data["size_bytes"],
                    },
                )
                return evidence_record
        except sqlite3.IntegrityError as exc:
            raise Conflict("An evidence record with this reference already exists") from exc

    @staticmethod
    def _insert_event(connection: sqlite3.Connection, event: dict[str, Any]) -> None:
        fields = [*EVENT_HASH_FIELDS, "event_hash"]
        values = [event[field] for field in fields]
        placeholders = ", ".join("?" for _ in fields)
        connection.execute(
            f"INSERT INTO custody_events ({', '.join(fields)}) VALUES ({placeholders})",
            values,
        )

    def _verify_event_rows(
        self, rows: list[sqlite3.Row], evidence_record: dict[str, Any]
    ) -> tuple[bool, str | None]:
        previous_hash: str | None = None
        current_custodian: str | None = None
        expected_fingerprint = evidence_record_fingerprint(evidence_record)
        for expected_sequence, row in enumerate(rows, start=1):
            event = dict(row)
            expected_hash = custody_event_hash(event, self.audit_hmac_key)
            if (
                event["sequence_no"] != expected_sequence
                or event["previous_hash"] != previous_hash
                or not hmac.compare_digest(event["evidence_fingerprint"], expected_fingerprint)
                or not hmac.compare_digest(event["event_hash"], expected_hash)
            ):
                return False, current_custodian
            if expected_sequence == 1:
                if (
                    event["action"] != "COLLECTED"
                    or event["from_custodian"] is not None
                    or event["actor"] != evidence_record["submitted_by"]
                    or event["to_custodian"] != evidence_record["initial_custodian"]
                    or event["occurred_at"] != evidence_record["acquired_at"]
                ):
                    return False, current_custodian
            elif (
                event["action"] != "TRANSFERRED"
                or event["from_custodian"] != current_custodian
                or event["to_custodian"] == current_custodian
            ):
                return False, current_custodian
            current_custodian = event["to_custodian"]
            previous_hash = event["event_hash"]
        return bool(rows), current_custodian

    def add_custody_transfer(
        self,
        evidence_id: str,
        data: dict[str, Any],
        *,
        actor_user_id: str | None = None,
        actor_label: str = "service-token",
    ) -> dict[str, Any]:
        occurred_at = _datetime_text(data["occurred_at"]) if data["occurred_at"] else utc_now()
        try:
            with self.transaction() as connection:
                evidence_row = connection.execute(
                    "SELECT * FROM evidence WHERE id = ?", (evidence_id,)
                ).fetchone()
                if evidence_row is None:
                    raise NotFound("Evidence record not found")
                evidence_record = dict(evidence_row)
                fingerprint = evidence_record_fingerprint(evidence_record)
                rows = connection.execute(
                    "SELECT * FROM custody_events WHERE evidence_id = ? ORDER BY sequence_no",
                    (evidence_id,),
                ).fetchall()
                valid, current_custodian = self._verify_event_rows(rows, evidence_record)
                if not valid:
                    raise IntegrityFailure("Custody history failed integrity verification")
                if data["from_custodian"] != current_custodian:
                    raise Conflict("from_custodian does not match the current custodian")
                if data["to_custodian"] == current_custodian:
                    raise Conflict("The new custodian must be different from the current custodian")
                if rows and occurred_at < rows[-1]["occurred_at"]:
                    raise Conflict("Custody event time cannot precede the previous event")
                event = self._event_record(
                    evidence_id=evidence_id,
                    sequence_no=len(rows) + 1,
                    action="TRANSFERRED",
                    actor=data["actor"],
                    from_custodian=data["from_custodian"],
                    to_custodian=data["to_custodian"],
                    note=data["note"],
                    occurred_at=occurred_at,
                    previous_hash=rows[-1]["event_hash"],
                    evidence_fingerprint=fingerprint,
                )
                self._insert_event(connection, event)
                append_audit_event(
                    connection,
                    self.audit_hmac_key,
                    actor_user_id=actor_user_id,
                    actor_label=actor_label,
                    action="custody.transferred",
                    resource_type="evidence",
                    resource_id=evidence_id,
                    details={
                        "sequence_no": event["sequence_no"],
                        "from_custodian": event["from_custodian"],
                        "to_custodian": event["to_custodian"],
                    },
                )
                return event
        except sqlite3.IntegrityError as exc:
            raise Conflict("Custody event could not be recorded") from exc

    def get_custody_chain(self, evidence_id: str) -> dict[str, Any]:
        connection = self.connect()
        try:
            evidence_row = connection.execute(
                "SELECT * FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
            if evidence_row is None:
                raise NotFound("Evidence record not found")
            evidence_record = dict(evidence_row)
            rows = connection.execute(
                "SELECT * FROM custody_events WHERE evidence_id = ? ORDER BY sequence_no",
                (evidence_id,),
            ).fetchall()
            valid, current_custodian = self._verify_event_rows(rows, evidence_record)
            return {
                "evidence_id": evidence_id,
                "chain_valid": valid,
                "current_custodian": current_custodian,
                "events": [dict(row) for row in rows],
            }
        finally:
            connection.close()


IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'INVESTIGATOR', 'REVIEWER', 'AUDITOR')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_role_active ON users(role, is_active);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    token_hash TEXT NOT NULL UNIQUE,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions(user_id, revoked_at, expires_at);
CREATE TABLE IF NOT EXISTS audit_events (
    sequence_no INTEGER PRIMARY KEY CHECK (sequence_no >= 1),
    actor_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    actor_label TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    occurred_at TEXT NOT NULL,
    previous_hash TEXT,
    event_hash TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'application audit events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'application audit events are append-only');
END;
CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL,
    attempted_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_failures_key_time
    ON login_failures(key_hash, attempted_at DESC);
PRAGMA user_version = 3;
"""

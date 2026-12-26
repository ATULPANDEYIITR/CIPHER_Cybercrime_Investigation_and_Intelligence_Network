from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from cipher.database import Database, SCHEMA
from cipher.errors import IntegrityFailure
from cipher.security import LEGACY_EVENT_HASH_FIELDS, legacy_custody_event_hash

AUDIT_KEY = "m" * 48
CASE_ID = "legacy-case-001"
EVIDENCE_ID = "legacy-evidence-001"


def create_v1_database(
    path: Path, *, tamper_event: bool = False, tamper_initial_custodian: bool = False
) -> None:
    """Create the original v1 layout with signed collection and transfer events."""
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE cases (
            id TEXT PRIMARY KEY,
            reference TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            incident_type TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            priority TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE evidence (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            reference TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            initial_custodian TEXT NOT NULL,
            acquired_at TEXT NOT NULL,
            sha256_digest TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            media_type TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE custody_events (
            event_id TEXT PRIMARY KEY,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
            sequence_no INTEGER NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            from_custodian TEXT,
            to_custodian TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            occurred_at TEXT NOT NULL,
            previous_hash TEXT,
            event_hash TEXT NOT NULL,
            UNIQUE(evidence_id, sequence_no)
        );
        CREATE TRIGGER custody_events_no_update
        BEFORE UPDATE ON custody_events
        BEGIN
            SELECT RAISE(ABORT, 'custody events are append-only');
        END;
        CREATE TRIGGER custody_events_no_delete
        BEFORE DELETE ON custody_events
        BEGIN
            SELECT RAISE(ABORT, 'custody events are append-only');
        END;
        """
    )
    timestamp = "2026-12-22T10:30:00Z"
    connection.execute(
        """INSERT INTO cases
        (id, reference, title, incident_type, summary, status, priority, created_at, updated_at)
        VALUES (?, ?, ?, ?, '', 'OPEN', 'NORMAL', ?, ?)""",
        (CASE_ID, "LEGACY-CASE-001", "Legacy case", "TEST", timestamp, timestamp),
    )
    connection.execute(
        """INSERT INTO evidence
        (id, case_id, reference, description, submitted_by, initial_custodian,
         acquired_at, sha256_digest, size_bytes, media_type, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            EVIDENCE_ID,
            CASE_ID,
            "LEGACY-EVIDENCE-001",
            "Legacy evidence record",
            "Investigator A",
            "Evidence Unit",
            timestamp,
            "a" * 64,
            128,
            "application/octet-stream",
            timestamp,
        ),
    )
    event = {
        "event_id": "legacy-event-001",
        "evidence_id": EVIDENCE_ID,
        "sequence_no": 1,
        "action": "COLLECTED",
        "actor": "Investigator A",
        "from_custodian": None,
        "to_custodian": "Evidence Unit",
        "note": "Initial evidence registration",
        "occurred_at": timestamp,
        "previous_hash": None,
    }
    event_hash = legacy_custody_event_hash(event, AUDIT_KEY)
    fields = [*LEGACY_EVENT_HASH_FIELDS, "event_hash"]
    insert_sql = (
        f"INSERT INTO custody_events ({', '.join(fields)}) "
        f"VALUES ({', '.join('?' for _ in fields)})"
    )
    connection.execute(
        insert_sql,
        [event[field] for field in LEGACY_EVENT_HASH_FIELDS] + [event_hash],
    )
    transfer = {
        "event_id": "legacy-event-002",
        "evidence_id": EVIDENCE_ID,
        "sequence_no": 2,
        "action": "TRANSFERRED",
        "actor": "Investigator B",
        "from_custodian": "Evidence Unit",
        "to_custodian": "Forensic Lab",
        "note": "Legacy sealed handover",
        "occurred_at": "2026-12-22T11:30:00Z",
        "previous_hash": event_hash,
    }
    transfer_hash = legacy_custody_event_hash(transfer, AUDIT_KEY)
    connection.execute(
        insert_sql,
        [transfer[field] for field in LEGACY_EVENT_HASH_FIELDS] + [transfer_hash],
    )
    if tamper_event:
        connection.execute("DROP TRIGGER custody_events_no_update")
        connection.execute(
            "UPDATE custody_events SET note = 'modified after signing' WHERE event_id = ?",
            (event["event_id"],),
        )
    if tamper_initial_custodian:
        connection.execute(
            "UPDATE evidence SET initial_custodian = 'Tampered Unit' WHERE id = ?",
            (EVIDENCE_ID,),
        )
    connection.execute("PRAGMA user_version = 1")
    connection.commit()
    connection.close()


def test_v1_migration_binds_evidence_metadata_and_preserves_valid_chain(tmp_path: Path) -> None:
    path = tmp_path / "legacy-valid.db"
    create_v1_database(path)

    database = Database(str(path), AUDIT_KEY)
    database.initialize()

    connection = database.connect()
    try:
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(custody_events)")}
    finally:
        connection.close()

    chain = database.get_custody_chain(EVIDENCE_ID)
    assert schema_version == 3
    assert "evidence_fingerprint" in columns
    assert chain["chain_valid"] is True
    assert chain["current_custodian"] == "Forensic Lab"
    assert len(chain["events"]) == 2
    assert chain["events"][0]["evidence_fingerprint"]
    assert chain["events"][1]["evidence_fingerprint"] == chain["events"][0]["evidence_fingerprint"]
    assert chain["events"][1]["previous_hash"] == chain["events"][0]["event_hash"]


def test_v1_migration_refuses_to_resign_invalid_legacy_history(tmp_path: Path) -> None:
    path = tmp_path / "legacy-tampered.db"
    create_v1_database(path, tamper_event=True)

    database = Database(str(path), AUDIT_KEY)
    with pytest.raises(IntegrityFailure, match="Legacy custody history"):
        database.initialize()

    connection = sqlite3.connect(path)
    try:
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
        columns = {row[1] for row in connection.execute("PRAGMA table_info(custody_events)")}
    finally:
        connection.close()

    assert schema_version == 1
    assert "evidence_fingerprint" not in columns


def test_v1_migration_requires_original_audit_key(tmp_path: Path) -> None:
    path = tmp_path / "legacy-key-required.db"
    create_v1_database(path)

    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        Database(str(path), "short-key").initialize()


def test_v1_migration_refuses_collection_metadata_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "legacy-metadata-mismatch.db"
    create_v1_database(path, tamper_initial_custodian=True)

    with pytest.raises(IntegrityFailure, match="does not match evidence metadata"):
        Database(str(path), AUDIT_KEY).initialize()

    connection = sqlite3.connect(path)
    try:
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
    finally:
        connection.close()
    assert schema_version == 1



def test_v2_migration_adds_identity_schema(tmp_path: Path) -> None:
    path = tmp_path / "schema-v2.db"
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
    connection.close()

    Database(str(path), AUDIT_KEY).initialize()

    connection = sqlite3.connect(path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()
    assert version == 3
    assert {"users", "sessions", "audit_events", "login_failures"}.issubset(tables)

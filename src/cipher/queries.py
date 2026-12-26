"""Indexed, parameterized query helpers for case and evidence discovery."""

from __future__ import annotations

import sqlite3
from typing import Any

from .database import Database
from .errors import NotFound


def initialize_search_indexes(database: Database) -> None:
    """Create additive indexes used by common case and evidence filters."""
    connection = database.connect()
    try:
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_cases_status_created_at "
            "ON cases(status, created_at DESC, id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_cases_priority_created_at "
            "ON cases(priority, created_at DESC, id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_evidence_case_sha256 "
            "ON evidence(case_id, sha256_digest)"
        )
    finally:
        connection.close()


def _literal_contains(value: str) -> str:
    """Build a literal substring pattern without treating user wildcards as SQL syntax."""
    escaped = value.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{escaped}%"


def search_cases(
    database: Database,
    limit: int,
    offset: int,
    *,
    status: str | None = None,
    priority: str | None = None,
    q: str | None = None,
) -> list[dict[str, Any]]:
    """Return cases matching optional exact filters and a literal text query."""
    conditions: list[str] = []
    parameters: list[Any] = []

    if status is not None:
        conditions.append("status = ?")
        parameters.append(status)
    if priority is not None:
        conditions.append("priority = ?")
        parameters.append(priority)
    if q is not None:
        pattern = _literal_contains(q)
        conditions.append(
            "(reference LIKE ? ESCAPE '!' OR title LIKE ? ESCAPE '!' "
            "OR incident_type LIKE ? ESCAPE '!' OR summary LIKE ? ESCAPE '!')"
        )
        parameters.extend([pattern] * 4)

    where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    parameters.extend((limit, offset))
    connection = database.connect()
    try:
        rows = connection.execute(
            "SELECT * FROM cases"
            f"{where_clause} ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
            parameters,
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def search_evidence(
    database: Database,
    case_id: str,
    limit: int,
    offset: int,
    *,
    q: str | None = None,
    reference: str | None = None,
    sha256_digest: str | None = None,
) -> list[dict[str, Any]]:
    """Return evidence metadata for a case using safe, optional filters."""
    conditions = ["case_id = ?"]
    parameters: list[Any] = [case_id]

    if q is not None:
        pattern = _literal_contains(q)
        conditions.append(
            "(reference LIKE ? ESCAPE '!' OR description LIKE ? ESCAPE '!' "
            "OR media_type LIKE ? ESCAPE '!')"
        )
        parameters.extend((pattern, pattern, pattern))
    if reference is not None:
        conditions.append("reference = ?")
        parameters.append(reference.upper())
    if sha256_digest is not None:
        conditions.append("sha256_digest = ?")
        parameters.append(sha256_digest.lower())

    parameters.extend((limit, offset))
    connection = database.connect()
    try:
        exists = connection.execute(
            "SELECT 1 FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if exists is None:
            raise NotFound("Case not found")
        rows = connection.execute(
            "SELECT * FROM evidence WHERE "
            f"{' AND '.join(conditions)} ORDER BY created_at, id LIMIT ? OFFSET ?",
            parameters,
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()

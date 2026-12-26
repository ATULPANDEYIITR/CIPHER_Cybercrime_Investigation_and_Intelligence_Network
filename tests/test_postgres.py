from __future__ import annotations

import os
from collections.abc import Iterator
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import make_conninfo

from cipher.api import create_app
from cipher.config import Settings


ADMIN_EMAIL = "pg-admin@example.test"
ADMIN_PASSWORD = "Postgres-Admin-Password-2026!"
INVESTIGATOR_EMAIL = "pg-investigator@example.test"
INVESTIGATOR_PASSWORD = "Postgres-Investigator-2026!"


@pytest.fixture
def postgres_schema_url() -> Iterator[str]:
    """Give each test an isolated schema inside the CI PostgreSQL database."""
    base_url = os.getenv("CIPHER_TEST_DATABASE_URL")
    if not base_url:
        pytest.skip("CIPHER_TEST_DATABASE_URL is not configured")

    schema = f"cipher_test_{uuid4().hex}"
    with psycopg.connect(base_url, autocommit=True) as connection:
        connection.execute(f'CREATE SCHEMA "{schema}"')

    isolated_url = make_conninfo(base_url, options=f"-c search_path={schema}")
    try:
        yield isolated_url
    finally:
        with psycopg.connect(base_url, autocommit=True) as connection:
            connection.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_postgres_named_users_rbac_cases_evidence_and_integrity(
    postgres_schema_url: str,
) -> None:
    settings = Settings(
        database_url=postgres_schema_url,
        auth_mode="identity",
        audit_hmac_key="p" * 48,
        session_ttl_minutes=30,
    )
    app = create_app(settings)

    with TestClient(app) as client:
        app.state.identity.create_user(
            email=ADMIN_EMAIL,
            display_name="PostgreSQL Administrator",
            password=ADMIN_PASSWORD,
            role="ADMIN",
            actor_label="postgres-integration-bootstrap",
        )
        admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

        for email, name, password, role in (
            (
                INVESTIGATOR_EMAIL,
                "PostgreSQL Investigator",
                INVESTIGATOR_PASSWORD,
                "INVESTIGATOR",
            ),
            (
                "pg-reviewer@example.test",
                "PostgreSQL Reviewer",
                "Postgres-Reviewer-Password-2026!",
                "REVIEWER",
            ),
            (
                "pg-auditor@example.test",
                "PostgreSQL Auditor",
                "Postgres-Auditor-Password-2026!",
                "AUDITOR",
            ),
        ):
            created = client.post(
                "/api/v1/users",
                headers=admin_headers,
                json={
                    "email": email,
                    "display_name": name,
                    "password": password,
                    "role": role,
                },
            )
            assert created.status_code == 201, created.text

        investigator_headers = _login(
            client,
            INVESTIGATOR_EMAIL,
            INVESTIGATOR_PASSWORD,
        )
        case_response = client.post(
            "/api/v1/cases",
            headers=investigator_headers,
            json={
                "reference": "CIPHER-PG-001",
                "title": "PostgreSQL-backed investigation",
                "incident_type": "ACCOUNT_COMPROMISE",
                "summary": "Case created by a named investigator.",
                "priority": "HIGH",
            },
        )
        assert case_response.status_code == 201, case_response.text
        case = case_response.json()

        duplicate = client.post(
            "/api/v1/cases",
            headers=investigator_headers,
            json={
                "reference": "CIPHER-PG-001",
                "title": "Duplicate reference case",
                "incident_type": "ACCOUNT_COMPROMISE",
                "summary": "",
                "priority": "NORMAL",
            },
        )
        assert duplicate.status_code == 409

        evidence_response = client.post(
            f"/api/v1/cases/{case['id']}/evidence",
            headers=investigator_headers,
            json={
                "reference": "CIPHER-PG-EVIDENCE-001",
                "description": "Preserved access log metadata",
                "submitted_by": "Caller-supplied identity must be ignored",
                "initial_custodian": "Evidence Unit",
                "acquired_at": "2026-12-26T09:30:00Z",
                "sha256_digest": "a" * 64,
                "size_bytes": 4096,
                "media_type": "application/json",
            },
        )
        assert evidence_response.status_code == 201, evidence_response.text
        evidence = evidence_response.json()
        assert evidence["submitted_by"] == "PostgreSQL Investigator"

        transfer = client.post(
            f"/api/v1/evidence/{evidence['id']}/custody-transfers",
            headers=investigator_headers,
            json={
                "from_custodian": "Evidence Unit",
                "to_custodian": "Digital Forensics Lab",
                "actor": "Caller-supplied identity must be ignored",
                "note": "Controlled PostgreSQL integration transfer.",
                "occurred_at": "2026-12-26T10:30:00Z",
            },
        )
        assert transfer.status_code == 201, transfer.text
        assert transfer.json()["actor"] == "PostgreSQL Investigator"

        chain = client.get(
            f"/api/v1/evidence/{evidence['id']}/custody-chain",
            headers=investigator_headers,
        )
        assert chain.status_code == 200
        assert chain.json()["chain_valid"] is True
        assert chain.json()["current_custodian"] == "Digital Forensics Lab"

        reviewer_headers = _login(
            client,
            "pg-reviewer@example.test",
            "Postgres-Reviewer-Password-2026!",
        )
        assert client.get("/api/v1/cases", headers=reviewer_headers).status_code == 200
        assert (
            client.patch(
                f"/api/v1/cases/{case['id']}",
                headers=reviewer_headers,
                json={"status": "CLOSED"},
            ).status_code
            == 403
        )

        auditor_headers = _login(
            client,
            "pg-auditor@example.test",
            "Postgres-Auditor-Password-2026!",
        )
        audit = client.get("/api/v1/audit-events", headers=auditor_headers)
        assert audit.status_code == 200
        actions = [event["action"] for event in audit.json()]
        assert "user.created" in actions
        assert "case.created" in actions
        assert "evidence.registered" in actions
        assert "custody.transferred" in actions
        assert (
            client.post(
                "/api/v1/cases",
                headers=auditor_headers,
                json={
                    "reference": "CIPHER-PG-AUDITOR-001",
                    "title": "Read-only role test",
                    "incident_type": "TEST",
                    "summary": "",
                    "priority": "LOW",
                },
            ).status_code
            == 403
        )

    # The PostgreSQL trigger independently prevents application-level mutation
    # of evidence metadata, even if a query bypasses the FastAPI authorization layer.
    connection = psycopg.connect(postgres_schema_url)
    try:
        with pytest.raises(psycopg.Error) as captured:
            connection.execute(
                "UPDATE evidence SET description = %s WHERE reference = %s",
                ("tampered outside the API", "CIPHER-PG-EVIDENCE-001"),
            )
        assert captured.value.sqlstate == "55000"
        connection.rollback()
    finally:
        connection.close()

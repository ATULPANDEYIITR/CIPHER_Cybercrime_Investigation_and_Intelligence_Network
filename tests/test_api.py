from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from cipher.api import create_app
from cipher.config import Settings


def case_payload(reference: str = "CIPHER-2026-001") -> dict[str, str]:
    return {
        "reference": reference,
        "title": "Unauthorized account access report",
        "incident_type": "ACCOUNT_COMPROMISE",
        "summary": "Initial report for controlled testing.",
        "priority": "HIGH",
    }


def evidence_payload(reference: str = "EVIDENCE-001") -> dict[str, object]:
    return {
        "reference": reference,
        "description": "Exported log archive from the reporting system",
        "submitted_by": "Investigator A",
        "initial_custodian": "Evidence Unit",
        "acquired_at": datetime(2026, 12, 22, 10, 30, tzinfo=UTC).isoformat(),
        "sha256_digest": "a" * 64,
        "size_bytes": 4096,
        "media_type": "application/zip",
    }


def create_case(client: TestClient) -> dict[str, object]:
    response = client.post("/api/v1/cases", json=case_payload())
    assert response.status_code == 201
    return response.json()


def test_health_and_security_headers(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


def test_api_requires_bearer_token(tmp_path) -> None:
    app = create_app(
        Settings(
            database_path=str(tmp_path / "auth.db"),
            api_token="s" * 48,
            audit_hmac_key="h" * 48,
        )
    )
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/cases")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_unconfigured_service_fails_closed(tmp_path) -> None:
    app = create_app(Settings(database_path=str(tmp_path / "unconfigured.db")))
    with TestClient(app) as test_client:
        health = test_client.get("/healthz")
        api = test_client.get("/api/v1/cases")
    assert health.status_code == 503
    assert api.status_code == 503


def test_create_list_get_and_update_case(client: TestClient) -> None:
    created = create_case(client)
    case_id = created["id"]
    assert created["reference"] == "CIPHER-2026-001"
    assert created["status"] == "OPEN"

    listing = client.get("/api/v1/cases?limit=10&offset=0")
    assert listing.status_code == 200
    assert len(listing.json()) == 1

    fetched = client.get(f"/api/v1/cases/{case_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == case_id

    updated = client.patch(
        f"/api/v1/cases/{case_id}",
        json={"status": "UNDER_REVIEW", "priority": "CRITICAL"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "UNDER_REVIEW"
    assert updated.json()["priority"] == "CRITICAL"


def test_case_reference_is_normalized_and_unique(client: TestClient) -> None:
    created = client.post("/api/v1/cases", json=case_payload("cipher-duplicate-01"))
    assert created.status_code == 201
    assert created.json()["reference"] == "CIPHER-DUPLICATE-01"

    duplicate = client.post("/api/v1/cases", json=case_payload("CIPHER-DUPLICATE-01"))
    assert duplicate.status_code == 409


def test_case_validation_rejects_extra_fields_and_bad_pagination(client: TestClient) -> None:
    invalid = client.post("/api/v1/cases", json={**case_payload(), "unexpected": "value"})
    assert invalid.status_code == 422
    assert all("input" not in error for error in invalid.json()["detail"])
    pagination = client.get("/api/v1/cases?limit=0")
    assert pagination.status_code == 422


def test_not_found_case_is_404(client: TestClient) -> None:
    response = client.get("/api/v1/cases/not-a-real-id")
    assert response.status_code == 404


def test_register_evidence_and_verify_initial_custody(client: TestClient) -> None:
    case = create_case(client)
    response = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload())
    assert response.status_code == 201
    evidence = response.json()
    assert evidence["sha256_digest"] == "a" * 64
    assert evidence["size_bytes"] == 4096

    listing = client.get(f"/api/v1/cases/{case['id']}/evidence")
    assert listing.status_code == 200
    assert len(listing.json()) == 1

    chain = client.get(f"/api/v1/evidence/{evidence['id']}/custody-chain")
    assert chain.status_code == 200
    assert chain.json()["chain_valid"] is True
    assert chain.json()["current_custodian"] == "Evidence Unit"
    assert len(chain.json()["events"][0]["evidence_fingerprint"]) == 64
    assert [event["action"] for event in chain.json()["events"]] == ["COLLECTED"]


def test_transfer_requires_current_custodian_and_appends_hash_chain(
    client: TestClient,
) -> None:
    case = create_case(client)
    evidence_response = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload())
    evidence_id = evidence_response.json()["id"]

    invalid_transfer = client.post(
        f"/api/v1/evidence/{evidence_id}/custody-transfers",
        json={
            "from_custodian": "Wrong Unit",
            "to_custodian": "Forensic Lab",
            "actor": "Investigator A",
        },
    )
    assert invalid_transfer.status_code == 409

    valid_transfer = client.post(
        f"/api/v1/evidence/{evidence_id}/custody-transfers",
        json={
            "from_custodian": "Evidence Unit",
            "to_custodian": "Forensic Lab",
            "actor": "Investigator A",
            "note": "Sealed handover recorded.",
            "occurred_at": "2026-12-22T12:00:00+00:00",
        },
    )
    assert valid_transfer.status_code == 201
    assert valid_transfer.json()["sequence_no"] == 2
    assert len(valid_transfer.json()["evidence_fingerprint"]) == 64

    chain = client.get(f"/api/v1/evidence/{evidence_id}/custody-chain").json()
    assert chain["chain_valid"] is True
    assert chain["current_custodian"] == "Forensic Lab"
    assert [event["action"] for event in chain["events"]] == ["COLLECTED", "TRANSFERRED"]


def test_evidence_validation_requires_timezone_and_sha256(client: TestClient) -> None:
    case = create_case(client)
    invalid_payload = evidence_payload()
    invalid_payload["sha256_digest"] = "not-a-digest"
    response = client.post(f"/api/v1/cases/{case['id']}/evidence", json=invalid_payload)
    assert response.status_code == 422


def test_evidence_reference_is_unique(client: TestClient) -> None:
    case = create_case(client)
    first = client.post(
        f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload("EVIDENCE-DUP-01")
    )
    second = client.post(
        f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload("EVIDENCE-DUP-01")
    )
    assert first.status_code == 201
    assert second.status_code == 409


def test_custody_records_are_append_only(client: TestClient) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    connection = client.app.state.database.connect()
    try:
        try:
            connection.execute(
                "UPDATE custody_events SET note = 'rewritten' WHERE evidence_id = ?",
                (evidence["id"],),
            )
        except sqlite3.IntegrityError as exc:
            assert "append-only" in str(exc)
        else:
            raise AssertionError("Custody event update unexpectedly succeeded")
    finally:
        connection.close()


def test_transfer_to_same_custodian_is_rejected(client: TestClient) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    response = client.post(
        f"/api/v1/evidence/{evidence['id']}/custody-transfers",
        json={
            "from_custodian": "Evidence Unit",
            "to_custodian": "Evidence Unit",
            "actor": "Investigator A",
        },
    )
    assert response.status_code == 409


def test_tampered_custody_record_is_detected(client: TestClient) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    database = client.app.state.database
    connection = database.connect()
    try:
        connection.execute("DROP TRIGGER custody_events_no_update")
        connection.execute(
            "UPDATE custody_events SET note = 'tampered' WHERE evidence_id = ?",
            (evidence["id"],),
        )
    finally:
        connection.close()

    chain = client.get(f"/api/v1/evidence/{evidence['id']}/custody-chain")
    assert chain.status_code == 200
    assert chain.json()["chain_valid"] is False
    assert chain.json()["current_custodian"] is None

    blocked_transfer = client.post(
        f"/api/v1/evidence/{evidence['id']}/custody-transfers",
        json={
            "from_custodian": "Evidence Unit",
            "to_custodian": "Forensic Lab",
            "actor": "Investigator A",
        },
    )
    assert blocked_transfer.status_code == 409


def test_custody_event_time_cannot_move_backwards(client: TestClient) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    response = client.post(
        f"/api/v1/evidence/{evidence['id']}/custody-transfers",
        json={
            "from_custodian": "Evidence Unit",
            "to_custodian": "Forensic Lab",
            "actor": "Investigator A",
            "occurred_at": "2026-12-21T10:00:00Z",
        },
    )
    assert response.status_code == 409
    assert response.json()["detail"] == "Custody event time cannot precede the previous event"


def test_api_and_audit_secrets_must_be_distinct(tmp_path) -> None:
    shared_secret = "x" * 48
    app = create_app(
        Settings(
            database_path=str(tmp_path / "same-secret.db"),
            api_token=shared_secret,
            audit_hmac_key=shared_secret,
        )
    )
    with TestClient(app) as test_client:
        response = test_client.get(
            "/api/v1/cases", headers={"Authorization": f"Bearer {shared_secret}"}
        )
        health = test_client.get("/healthz")
    assert response.status_code == 503
    assert health.status_code == 503


def test_evidence_metadata_records_are_append_only(client: TestClient) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    connection = client.app.state.database.connect()
    try:
        try:
            connection.execute(
                "UPDATE evidence SET sha256_digest = ? WHERE id = ?",
                ("b" * 64, evidence["id"]),
            )
        except sqlite3.IntegrityError as exc:
            assert "immutable" in str(exc)
        else:
            raise AssertionError("Evidence metadata update unexpectedly succeeded")
    finally:
        connection.close()


def test_tampered_evidence_metadata_invalidates_chain_and_blocks_transfer(
    client: TestClient,
) -> None:
    case = create_case(client)
    evidence = client.post(f"/api/v1/cases/{case['id']}/evidence", json=evidence_payload()).json()
    connection = client.app.state.database.connect()
    try:
        connection.execute("DROP TRIGGER evidence_no_update")
        connection.execute(
            "UPDATE evidence SET sha256_digest = ? WHERE id = ?",
            ("b" * 64, evidence["id"]),
        )
    finally:
        connection.close()

    chain = client.get(f"/api/v1/evidence/{evidence['id']}/custody-chain")
    assert chain.status_code == 200
    assert chain.json()["chain_valid"] is False
    assert chain.json()["current_custodian"] is None

    blocked_transfer = client.post(
        f"/api/v1/evidence/{evidence['id']}/custody-transfers",
        json={
            "from_custodian": "Evidence Unit",
            "to_custodian": "Forensic Lab",
            "actor": "Investigator A",
        },
    )
    assert blocked_transfer.status_code == 409

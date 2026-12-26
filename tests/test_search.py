from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient


def case_payload(reference: str = "CIPHER-2026-001") -> dict[str, str]:
    return {
        "reference": reference,
        "title": "Unauthorized account access report",
        "incident_type": "ACCOUNT_COMPROMISE",
        "summary": "Initial report for controlled testing.",
        "priority": "HIGH",
    }


def evidence_payload(reference: str) -> dict[str, object]:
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


def test_case_search_supports_status_priority_and_literal_text(client: TestClient) -> None:
    first = client.post("/api/v1/cases", json=case_payload()).json()
    updated = client.patch(
        f"/api/v1/cases/{first['id']}",
        json={"status": "UNDER_REVIEW", "priority": "CRITICAL"},
    )
    assert updated.status_code == 200

    second_payload = case_payload("CIPHER-2026-002")
    second_payload["title"] = "Phishing payment diversion"
    second_payload["incident_type"] = "PAYMENT_FRAUD"
    second_payload["priority"] = "LOW"
    second = client.post("/api/v1/cases", json=second_payload)
    assert second.status_code == 201

    filtered = client.get(
        "/api/v1/cases",
        params={"status": "UNDER_REVIEW", "priority": "CRITICAL", "q": "unauthorized"},
    )
    assert filtered.status_code == 200
    assert [case["id"] for case in filtered.json()] == [first["id"]]

    unmatched_status = client.get("/api/v1/cases", params={"status": "CLOSED"})
    assert unmatched_status.status_code == 200
    assert unmatched_status.json() == []

    literal_wildcard = client.get("/api/v1/cases", params={"q": "%"})
    assert literal_wildcard.status_code == 200
    assert literal_wildcard.json() == []

    invalid_filter = client.get("/api/v1/cases", params={"status": "UNKNOWN"})
    assert invalid_filter.status_code == 422


def test_evidence_search_supports_reference_digest_and_text(client: TestClient) -> None:
    case_response = client.post("/api/v1/cases", json=case_payload())
    assert case_response.status_code == 201
    case_id = case_response.json()["id"]

    first = evidence_payload("EVIDENCE-SEARCH-01")
    second = evidence_payload("EVIDENCE-SEARCH-02")
    second["description"] = "Network packet capture from the gateway"
    second["media_type"] = "application/octet-stream"
    second["sha256_digest"] = "b" * 64

    for payload in (first, second):
        response = client.post(f"/api/v1/cases/{case_id}/evidence", json=payload)
        assert response.status_code == 201

    filtered = client.get(
        f"/api/v1/cases/{case_id}/evidence",
        params={
            "q": "packet capture",
            "reference": "evidence-search-02",
            "sha256_digest": "b" * 64,
        },
    )
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1
    assert filtered.json()[0]["reference"] == "EVIDENCE-SEARCH-02"

    invalid_digest = client.get(
        f"/api/v1/cases/{case_id}/evidence",
        params={"sha256_digest": "not-a-digest"},
    )
    assert invalid_digest.status_code == 422

    missing_case = client.get("/api/v1/cases/not-a-case/evidence", params={"q": "packet"})
    assert missing_case.status_code == 404

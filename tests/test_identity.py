from __future__ import annotations

import hashlib
import sqlite3

import pytest
from fastapi.testclient import TestClient

from cipher.config import Settings
from cipher.errors import Conflict
from cipher.identity import IdentityStore, hash_password, verify_password
from cipher.api import create_app


ADMIN_EMAIL = "admin@example.test"
ADMIN_PASSWORD = "Strong-Test-Password-2026!"


@pytest.fixture
def identity_client(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "identity.db"),
        api_token="",
        audit_hmac_key="h" * 48,
        auth_mode="identity",
        session_ttl_minutes=30,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        admin = app.state.identity.create_user(
            email=ADMIN_EMAIL,
            display_name="Test Administrator",
            password=ADMIN_PASSWORD,
            role="ADMIN",
            actor_label="test-bootstrap",
        )
        yield client, admin


def login(client: TestClient, email: str, password: str) -> dict:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    client.headers.update({"Authorization": f"Bearer {result['access_token']}"})
    return result


def case_payload(reference: str = "CIPHER-IDENTITY-001") -> dict[str, str]:
    return {
        "reference": reference,
        "title": "Identity workflow test case",
        "incident_type": "ACCOUNT_COMPROMISE",
        "summary": "Created by an authenticated investigator.",
        "priority": "HIGH",
    }


def test_password_hash_uses_scrypt_and_rejects_invalid_passwords() -> None:
    encoded = hash_password("A-Secure-Password-2026!")
    assert encoded.startswith("scrypt$16384$8$1$")
    assert verify_password("A-Secure-Password-2026!", encoded)
    assert not verify_password("wrong-password", encoded)
    assert not verify_password("A-Secure-Password-2026!", "invalid")
    with pytest.raises(ValueError):
        hash_password("short")


def test_identity_login_me_logout_and_token_digest(identity_client) -> None:
    client, admin = identity_client
    result = login(client, ADMIN_EMAIL.upper(), ADMIN_PASSWORD)
    token = result["access_token"]

    assert result["user"]["id"] == admin["id"]
    assert result["user"]["role"] == "ADMIN"
    assert "password_hash" not in result["user"]

    connection = client.app.state.database.connect()
    try:
        stored = connection.execute(
            "SELECT token_hash FROM sessions WHERE user_id = ?", (admin["id"],)
        ).fetchone()["token_hash"]
    finally:
        connection.close()
    assert stored != token
    assert len(stored) == 64

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == ADMIN_EMAIL

    logout = client.post("/api/v1/auth/logout")
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_roles_allow_investigator_writes_but_restrict_reviewer(identity_client) -> None:
    client, _admin = identity_client
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    investigator = client.post(
        "/api/v1/users",
        json={
            "email": "investigator@example.test",
            "display_name": "Investigator One",
            "password": "Investigator-Password-2026!",
            "role": "INVESTIGATOR",
        },
    )
    assert investigator.status_code == 201
    reviewer = client.post(
        "/api/v1/users",
        json={
            "email": "reviewer@example.test",
            "display_name": "Case Reviewer",
            "password": "Reviewer-Password-2026!",
            "role": "REVIEWER",
        },
    )
    assert reviewer.status_code == 201

    login(client, "investigator@example.test", "Investigator-Password-2026!")
    created = client.post("/api/v1/cases", json=case_payload())
    assert created.status_code == 201
    assert created.json()["title"] == "Identity workflow test case"
    unauthorized = client.post(
        "/api/v1/users",
        json={
            "email": "unauthorized@example.test",
            "display_name": "Unauthorized User",
            "password": "Unauthorized-Password-2026!",
            "role": "ADMIN",
        },
    )
    assert unauthorized.status_code == 403

    login(client, "reviewer@example.test", "Reviewer-Password-2026!")
    assert client.get("/api/v1/cases").status_code == 200
    assert (
        client.post(
            "/api/v1/cases",
            json=case_payload("CIPHER-IDENTITY-002"),
        ).status_code
        == 403
    )


def test_admin_disabling_user_revokes_existing_sessions(identity_client) -> None:
    client, _admin = identity_client
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    created = client.post(
        "/api/v1/users",
        json={
            "email": "disable-me@example.test",
            "display_name": "Temporary Investigator",
            "password": "Temporary-Password-2026!",
            "role": "INVESTIGATOR",
        },
    )
    user_id = created.json()["id"]

    investigator_session = login(
        client, "disable-me@example.test", "Temporary-Password-2026!"
    )
    investigator_token = investigator_session["access_token"]
    assert client.get("/api/v1/auth/me").status_code == 200

    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    disabled = client.patch(f"/api/v1/users/{user_id}", json={"is_active": False})
    assert disabled.status_code == 200
    assert disabled.json()["is_active"] is False
    assert client.get("/api/v1/users").status_code == 200

    client.headers.update({"Authorization": f"Bearer {investigator_token}"})
    assert client.get("/api/v1/auth/me").status_code == 401


def test_last_active_admin_cannot_be_disabled(identity_client) -> None:
    client, admin = identity_client
    store: IdentityStore = client.app.state.identity
    with pytest.raises(Conflict, match="last active administrator"):
        store.update_user(
            admin["id"],
            {"is_active": False},
            actor_user_id=None,
            actor_label="maintenance-test",
        )


def test_auditor_can_verify_audit_but_cannot_change_cases(identity_client) -> None:
    client, _admin = identity_client
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    created = client.post(
        "/api/v1/users",
        json={
            "email": "auditor@example.test",
            "display_name": "Internal Auditor",
            "password": "Auditor-Password-2026!",
            "role": "AUDITOR",
        },
    )
    assert created.status_code == 201

    login(client, "auditor@example.test", "Auditor-Password-2026!")
    assert client.get("/api/v1/audit-events").status_code == 200
    assert client.get("/api/v1/cases").status_code == 200
    assert client.post(
        "/api/v1/cases", json=case_payload("CIPHER-AUDITOR-001")
    ).status_code == 403


def test_expired_session_is_rejected(identity_client) -> None:
    client, _admin = identity_client
    login_result = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    token = login_result["access_token"]

    connection = client.app.state.database.connect()
    try:
        connection.execute(
            "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
            ("2000-01-01T00:00:00Z", hashlib.sha256(token.encode()).hexdigest()),
        )
    finally:
        connection.close()

    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_failures_are_throttled(identity_client) -> None:
    client, _admin = identity_client
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": "incorrect-password"},
        )
        assert response.status_code == 401
    limited = client.post(
        "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "900"


def test_audit_events_are_verified_and_tampering_is_reported(identity_client) -> None:
    client, _admin = identity_client
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    created = client.post("/api/v1/cases", json=case_payload())
    assert created.status_code == 201

    events = client.get("/api/v1/audit-events")
    assert events.status_code == 200
    actions = [event["action"] for event in events.json()]
    assert "user.created" in actions
    assert "auth.login" in actions
    assert "case.created" in actions

    connection = client.app.state.database.connect()
    try:
        connection.execute("DROP TRIGGER audit_events_no_update")
        connection.execute(
            "UPDATE audit_events SET actor_label = 'tampered' WHERE sequence_no = 1"
        )
    finally:
        connection.close()

    assert client.get("/api/v1/audit-events").status_code == 409

    rejected_write = client.post(
        "/api/v1/cases",
        json=case_payload("CIPHER-AUDIT-BLOCKED"),
    )
    assert rejected_write.status_code == 409
    cases = client.get("/api/v1/cases")
    assert cases.status_code == 200
    assert all(case["reference"] != "CIPHER-AUDIT-BLOCKED" for case in cases.json())


def test_static_console_and_assets_are_served(identity_client) -> None:
    client, _admin = identity_client
    page = client.get("/")
    script = client.get("/assets/app.js")
    styles = client.get("/assets/styles.css")
    assert page.status_code == 200
    assert "CIPHER" in page.text
    assert script.status_code == 200
    assert "sessionStorage" in script.text
    assert styles.status_code == 200


def test_unconfigured_identity_auth_fails_closed(tmp_path) -> None:
    app = create_app(
        Settings(
            database_path=str(tmp_path / "missing-key.db"),
            auth_mode="identity",
        )
    )
    with TestClient(app) as client:
        health = client.get("/healthz")
        login_response = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        )
    assert health.status_code == 503
    assert login_response.status_code == 503

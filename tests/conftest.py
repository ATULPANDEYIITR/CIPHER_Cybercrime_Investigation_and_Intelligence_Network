from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from cipher.api import create_app
from cipher.config import Settings


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    settings = Settings(
        database_path=str(tmp_path / "cipher-test.db"),
        api_token="t" * 48,
        audit_hmac_key="h" * 48,
    )
    app = create_app(settings)
    with TestClient(app) as test_client:
        test_client.headers.update({"Authorization": f"Bearer {settings.api_token}"})
        yield test_client

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aibot.app import create_app
from aibot.config import Settings, load_settings

PASSPHRASE = "test-passphrase-ok"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load_settings(
        testing=True,
        data_dir=str(tmp_path / "data"),
        workspace=str(tmp_path / "work"),
        argon_memory_kib=8192,
        argon_time_cost=1,
        scheduler_enabled=False,
        rate_limit_per_minute=10000,
        block_anonymizers=False,
        permission_mode="confirm",
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    application = create_app(settings)
    with TestClient(application) as test_client:
        yield test_client


def enroll(client: TestClient, name: str = "Ada") -> str:
    response = client.post(
        "/api/setup/enroll",
        json={"display_name": name, "passphrase": PASSPHRASE},
    )
    assert response.status_code == 200, response.text
    token = response.json()["csrf_token"]
    assert isinstance(token, str)
    return token


def auth_headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}

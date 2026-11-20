from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from redforge.api import app
from redforge.database import get_db


@pytest.fixture
def client():
    db = Mock()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)


@pytest.mark.parametrize(
    "scanner,extension",
    [
        ("nessus", ".nessus"),
        ("nuclei", ".jsonl"),
        ("trivy", ".json"),
    ],
)
def test_valid_scanner_upload(client, scanner, extension):
    expected = {"status": "imported", "imported": 2, "sha256": "test"}

    with patch(
        f"redforge.scan_api.ingest_{scanner}",
        return_value=expected,
    ) as ingest:
        with patch.dict(
            "redforge.scan_api.SCANNERS",
            {scanner: (ingest, {extension})},
        ):
            response = client.post(
                f"/api/scans/{scanner}",
                files={"file": ("report" + extension, b"sample report")},
            )

    assert response.status_code == 200
    assert response.json() == expected
    ingest.assert_called_once()


@pytest.mark.parametrize(
    "scanner",
    ["nessus", "nuclei", "trivy"],
)
def test_invalid_extension(client, scanner):
    response = client.post(
        f"/api/scans/{scanner}",
        files={"file": ("report.txt", b"invalid")},
    )
    assert response.status_code == 400


def test_empty_upload(client):
    response = client.post(
        "/api/scans/trivy",
        files={"file": ("report.json", b"")},
    )
    assert response.status_code == 400


def test_oversized_upload(client):
    response = client.post(
        "/api/scans/trivy",
        files={"file": ("report.json", b"x" * (10 * 1024 * 1024 + 1))},
    )
    assert response.status_code == 413


def test_parser_error_rolls_back(client):
    with patch(
        "redforge.scan_api.SCANNERS",
        {"trivy": (Mock(side_effect=ValueError("Invalid report")), {".json"})},
    ):
        response = client.post(
            "/api/scans/trivy",
            files={"file": ("report.json", b"invalid")},
        )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid report"

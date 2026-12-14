from fastapi.testclient import TestClient

from redforge.api import app


def test_read_only_blocks_changes_but_not_reads(monkeypatch):
    monkeypatch.setenv("REDFORGE_READ_ONLY", "1")
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    blocked = client.post("/api/scans/trivy", files={"file": ("t.json", b"{}")})
    assert blocked.status_code == 403 and "read-only" in blocked.json()["detail"]


def test_without_the_setting_nothing_is_blocked_by_the_guard(monkeypatch):
    monkeypatch.delenv("REDFORGE_READ_ONLY", raising=False)
    client = TestClient(app, raise_server_exceptions=False)  # the upload itself may fail (no database); only the guard matters
    r = client.post("/api/scans/trivy", files={"file": ("t.json", b"{}")})
    assert r.status_code != 403 or "read-only" not in r.text

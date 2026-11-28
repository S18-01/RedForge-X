import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from redforge.api import app
from redforge.database import get_db


def vuln(**kw):
    base = dict(finding_id="f", host_address="h", port=0, protocol="package", plugin_id="1", title="t",
                severity="high", cvss_score=8.0, cves=[], description="", solution="", evidence="")
    base.update(kw)
    return SimpleNamespace(**base)


ROWS = [
    vuln(finding_id="a", host_address="vulnerables/web-dvwa (debian 9.5)", plugin_id="TRIVY:openssl:CVE-2020-0001",
         title="CVE-2020-0001 bug", cves=["CVE-2020-0001"],
         evidence="Target: x; Package: openssl; Installed: 1.0.1; Fixed: 1.0.2"),
    vuln(finding_id="b", host_address="vulnerables/web-dvwa (debian 9.5)", plugin_id="TRIVY:bash:CVE-2020-0003",
         title="CVE-2020-0003 bug", cves=["CVE-2020-0003"], cvss_score=5.0, severity="medium",
         evidence="Target: x; Package: bash; Installed: 4.3; Fixed: Not available"),
]


@pytest.fixture
def client():
    db = Mock()
    db.query.return_value.all.return_value = ROWS
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as c:
            yield c
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_fix_plan_ranks_grouped_fixes(client):
    r = client.get("/api/fix-plan")
    assert r.status_code == 200
    body = r.json()
    assert body["finding_count"] == 2 and body["fix_count"] == 2
    assert [f["rank"] for f in body["fixes"]] == [1, 2]
    assert any("Upgrade openssl to 1.0.2" in f["title"] for f in body["fixes"])
    assert body["note"]


def test_fix_plan_top_is_validated(client):
    assert client.get("/api/fix-plan?top=0").status_code == 422
    assert client.get("/api/fix-plan?top=1").json()["shown"] == 1


def test_upload_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setenv("REDFORGE_UPLOAD_LIMIT", "2")
    ok = {"status": "imported", "imported": 0, "sha256": "x"}
    with patch.dict("redforge.scan_api.SCANNERS", {"trivy": (Mock(return_value=ok), {".json"})}):
        codes = [client.post("/api/scans/trivy", files={"file": ("r.json", b"{}")}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_api_keys_protect_uploads_and_plan(client, monkeypatch):
    digest = hashlib.sha256(b"viewer-secret").hexdigest()
    monkeypatch.setenv("REDFORGE_ENTERPRISE_KEYS", json.dumps({"v": {"sha256": digest, "role": "viewer"}}))
    assert client.get("/api/fix-plan").status_code == 401
    assert client.get("/api/fix-plan", headers={"x-redforge-api-key": "viewer-secret"}).status_code == 200
    r = client.post("/api/scans/trivy", files={"file": ("r.json", b"{}")}, headers={"x-redforge-api-key": "viewer-secret"})
    assert r.status_code == 403  # viewers may read, not upload


def test_alerts_flags_known_exploited_cve():
    rows = ROWS + [vuln(finding_id="k", host_address="203.0.113.10", port=80, protocol="tcp", plugin_id="NUCLEI:x",
                        title="Apache path traversal", cves=["CVE-2021-41773"])]
    db = Mock()
    db.query.return_value.all.return_value = rows
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as c:
            r = c.get("/api/alerts")
    finally:
        app.dependency_overrides.pop(get_db, None)
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["known_exploited"] == 1
    assert body["alerts"][0]["cve"] == "CVE-2021-41773"
    assert body["alerts"][0]["severity"] == "critical"

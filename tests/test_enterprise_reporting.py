import json
import math
import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from redforge.enterprise_reporting import forecast, export_findings
from redforge.enterprise_reporting_api import router
from redforge.enterprise_security import record, events


def test_forecast_reproducible():
    a = forecast(50, .1, 2, 3)
    assert a == forecast(50, .1, 2, 3)
    assert len(a['series']) == 4
    assert a['verified_prediction'] is False


def test_forecast_bounded():
    assert forecast(99, 1, 0, 2)['series'][-1]['modeled_risk'] == 100
    assert forecast(1, -1, 100, 2)['series'][-1]['modeled_risk'] == 0


@pytest.mark.parametrize('value', [float('nan'), float('inf'), -1, 101])
def test_invalid_initial_risk(value):
    with pytest.raises(ValueError):
        forecast(value, 0, 0, 1)


def test_csv_formula_injection():
    csv_text = export_findings([{'id': '=1+1', 'title': '@SUM(A1)', 'asset': '+cmd'}], 'csv')
    assert "'=1+1" in csv_text
    assert "'@SUM(A1)" in csv_text
    assert "'+cmd" in csv_text


def test_json_export():
    result = export_findings([{'id': 'CVE-1', 'title': 'Sample'}], 'json')
    assert result['findings'][0]['id'] == 'CVE-1'
    assert result['verified'] is False


def test_api():
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    assert client.post('/api/enterprise/risk-forecast', json={'initial_risk': 70}).status_code == 200
    response = client.post('/api/enterprise/report/export', json={'format': 'csv', 'findings': [{'id': 'F1'}]})
    assert response.status_code == 200
    assert 'text/csv' in response.headers['content-type']
    assert client.post('/api/enterprise/report/export', json={'format': 'xml', 'findings': []}).status_code == 422


def test_sqlite_audit_persistence(monkeypatch, tmp_path):
    database = tmp_path / 'audit.sqlite'
    monkeypatch.setenv('REDFORGE_AUDIT_SQLITE', str(database))
    record('test-user', '/api/enterprise/test', 200)
    assert any(row['identity'] == 'test-user' for row in events())
    with sqlite3.connect(database) as connection:
        assert connection.execute('SELECT COUNT(*) FROM enterprise_audit').fetchone()[0] == 1

"""Regression tests for database health authentication policy."""
import hashlib
import json

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from redforge.enterprise_security import authenticate

app = FastAPI()

@app.get('/health/database')
def protected_database_health(request: Request):
    authenticate(request, 'admin')
    return {'status': 'ok', 'database': 'test-db'}


def test_database_health_rejects_anonymous_production(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    assert TestClient(app).get('/health/database').status_code == 503


def test_database_health_requires_admin(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    keys = {role: {'sha256': hashlib.sha256(role.encode()).hexdigest(), 'role': role}
            for role in ('viewer', 'admin')}
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', json.dumps(keys))
    client = TestClient(app)
    assert client.get('/health/database').status_code == 401
    assert client.get('/health/database', headers={'x-redforge-api-key': 'viewer'}).status_code == 403
    assert client.get('/health/database', headers={'x-redforge-api-key': 'admin'}).status_code == 200

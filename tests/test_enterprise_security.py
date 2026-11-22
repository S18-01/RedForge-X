import hashlib
import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from redforge.enterprise_security import _config, authenticate, events, record
from redforge.enterprise_security_api import router

# Isolated access-control tests do not require a running Postgres database.
app = FastAPI()
app.include_router(router)

@app.post('/protected')
def protected(request: Request):
    principal = authenticate(request, 'analyst')
    record(principal['identity'], '/protected', 200)
    return {'identity': principal['identity']}


def test_open_local_mode(monkeypatch):
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    response = TestClient(app).get('/api/enterprise/security/status')
    assert response.status_code == 200
    assert response.json()['authentication'] == 'disabled'


def test_roles_and_audit(monkeypatch):
    def entry(value, role):
        return {'sha256': hashlib.sha256(value.encode()).hexdigest(), 'role': role}
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', json.dumps({
        'reader': entry('reader-secret', 'viewer'),
        'operator': entry('operator-secret', 'analyst'),
        'owner': entry('owner-secret', 'admin'),
    }))
    client = TestClient(app)
    assert client.post('/protected').status_code == 401
    assert client.post('/protected', headers={'x-redforge-api-key': 'bad'}).status_code == 401
    assert client.post('/protected', headers={'x-redforge-api-key': 'reader-secret'}).status_code == 403
    assert client.post('/protected', headers={'x-redforge-api-key': 'operator-secret'}).status_code == 200
    assert client.get('/api/enterprise/security/audit', headers={'x-redforge-api-key': 'operator-secret'}).status_code == 403
    audit = client.get('/api/enterprise/security/audit', headers={'x-redforge-api-key': 'owner-secret'})
    assert audit.status_code == 200
    assert any(event['identity'] == 'operator' for event in audit.json()['events'])


def test_bad_config_fails_closed(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', '{broken')
    with pytest.raises(RuntimeError):
        _config()

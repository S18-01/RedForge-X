import hashlib
import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from redforge.enterprise_security import authenticate, events, record
from redforge.enterprise_audit_pg import _engine, recent

app = FastAPI()

@app.get('/test')
def protected_route(request: Request):
    return authenticate(request, 'viewer')


def test_production_fails_closed(monkeypatch):
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    assert TestClient(app).get('/test').status_code == 503


def test_development_mode_explicit(monkeypatch):
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    monkeypatch.setenv('REDFORGE_ENV', 'development')
    assert TestClient(app).get('/test').json()['auth_mode'] == 'disabled'


def test_production_key(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', json.dumps({'reader': {'role': 'viewer', 'sha256': hashlib.sha256(b'secret').hexdigest()}}))
    assert TestClient(app).get('/test').status_code == 401
    assert TestClient(app).get('/test', headers={'x-redforge-api-key': 'secret'}).status_code == 200


def test_audit_pg_dispatch(monkeypatch):
    monkeypatch.setenv('REDFORGE_AUDIT_POSTGRES_URL', 'postgresql+psycopg://example.invalid/db')
    monkeypatch.delenv('REDFORGE_AUDIT_SQLITE', raising=False)
    with patch('redforge.enterprise_audit_pg.append') as append, patch('redforge.enterprise_audit_pg.recent', return_value=[{'identity': 'alice'}]) as get:
        record('alice', '/api/enterprise/simulation', 200)
        assert append.call_count == 1
        assert append.call_args.args[1]['identity'] == 'alice'
        assert events() == [{'identity': 'alice'}]
        get.assert_called_once()


def test_reject_non_postgres_url():
    with pytest.raises(ValueError):
        _engine('sqlite:///tmp/example.db')


def test_audit_limit_validation():
    with pytest.raises(ValueError):
        recent('postgresql+psycopg://example.invalid/db', 501)

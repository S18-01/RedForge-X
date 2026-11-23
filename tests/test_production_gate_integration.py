"""Integration checks against the real FastAPI app, not a stand-in router."""
import hashlib
import json
from unittest.mock import patch

from fastapi.testclient import TestClient

from redforge.api import app


def _keys():
    return json.dumps({
        name: {'sha256': hashlib.sha256(secret.encode()).hexdigest(), 'role': role}
        for name, secret, role in [
            ('reader', 'reader-test-secret', 'viewer'),
            ('operator', 'operator-test-secret', 'analyst'),
            ('owner', 'owner-test-secret', 'admin'),
        ]
    })


def test_real_app_fails_closed_when_keys_missing(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    with patch('redforge.api.record_enterprise_event'):
        with TestClient(app) as client:
            assert client.get('/api/demo-attack-graph').status_code == 503
            assert client.get('/api/enterprise/security/status').status_code == 503
            assert client.get('/health').status_code == 200


def test_real_app_authorization_and_audit(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', _keys())
    # Isolate audit storage while testing real API authentication and RBAC.
    monkeypatch.setattr('redforge.enterprise_security_api.audit_backend', lambda: ('postgresql', 'test-only'))
    monkeypatch.setattr('redforge.enterprise_security_api.events', lambda: [])
    with patch('redforge.api.record_enterprise_event') as audit:
        with TestClient(app) as client:
            assert client.get('/api/demo-attack-graph').status_code == 401
            viewer = {'x-redforge-api-key': 'reader-test-secret'}
            analyst = {'x-redforge-api-key': 'operator-test-secret'}
            admin = {'x-redforge-api-key': 'owner-test-secret'}
            assert client.get('/api/demo-attack-graph', headers=viewer).status_code == 200
            assert client.get('/api/enterprise/security/status', headers=viewer).status_code == 200
            assert client.get('/api/enterprise/security/audit', headers=viewer).status_code == 403
            assert client.get('/api/enterprise/security/audit', headers=analyst).status_code == 403
            assert client.get('/api/enterprise/security/audit', headers=admin).status_code == 200
            assert client.post('/api/enterprise/simulation', headers=viewer, json={}).status_code == 403
        assert audit.called
        assert any(call.args[0] == 'reader' and call.args[2] == 200 for call in audit.call_args_list)

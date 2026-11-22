import hashlib
import json
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from redforge.application_access import authorize_api_request
from fastapi import HTTPException

app = FastAPI()

@app.api_route('/api/hosts', methods=['GET', 'POST'])
def hosts(request: Request):
    try:
        return authorize_api_request(request) or {'mode': 'local'}
    except HTTPException as exc:
        from fastapi.responses import JSONResponse
        return JSONResponse({'detail': exc.detail}, status_code=exc.status_code)

@app.get('/health')
def health():
    return {'ok': True}


def test_development_legacy_api_unchanged(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'development')
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    assert TestClient(app).get('/api/hosts').json() == {'mode': 'local'}


def test_production_fails_closed_for_original_routes(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.delenv('REDFORGE_ENTERPRISE_KEYS', raising=False)
    assert TestClient(app).get('/api/hosts').status_code == 503
    assert TestClient(app).get('/health').status_code == 200


def test_viewer_cannot_write(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.setenv('REDFORGE_ENTERPRISE_KEYS', json.dumps({
        'viewer1': {'role': 'viewer', 'sha256': hashlib.sha256(b'viewer-secret').hexdigest()},
        'analyst1': {'role': 'analyst', 'sha256': hashlib.sha256(b'analyst-secret').hexdigest()}
    }))
    client = TestClient(app)
    assert client.get('/api/hosts', headers={'x-redforge-api-key': 'viewer-secret'}).status_code == 200
    assert client.post('/api/hosts', headers={'x-redforge-api-key': 'viewer-secret'}).status_code == 403
    assert client.post('/api/hosts', headers={'x-redforge-api-key': 'analyst-secret'}).status_code == 200
    assert client.get('/api/hosts').status_code == 401

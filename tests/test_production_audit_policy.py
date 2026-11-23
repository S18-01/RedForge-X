"""Durable audit policy regression checks."""
import pytest
from redforge.enterprise_security import audit_backend, record


def test_development_memory_allowed(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'development')
    monkeypatch.delenv('REDFORGE_AUDIT_POSTGRES_URL', raising=False)
    monkeypatch.delenv('REDFORGE_AUDIT_SQLITE', raising=False)
    assert audit_backend() == ('memory', None)
    record('test', '/api/example', 200)


def test_production_requires_postgres(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.delenv('REDFORGE_AUDIT_POSTGRES_URL', raising=False)
    monkeypatch.delenv('REDFORGE_AUDIT_SQLITE', raising=False)
    with pytest.raises(RuntimeError, match='Durable PostgreSQL'):
        audit_backend()
    with pytest.raises(RuntimeError, match='Durable PostgreSQL'):
        record('test', '/api/example', 401)


def test_production_rejects_sqlite(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.delenv('REDFORGE_AUDIT_POSTGRES_URL', raising=False)
    monkeypatch.setenv('REDFORGE_AUDIT_SQLITE', 'local.db')
    with pytest.raises(RuntimeError, match='PostgreSQL'):
        audit_backend()


def test_conflicting_backends_rejected(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'development')
    monkeypatch.setenv('REDFORGE_AUDIT_POSTGRES_URL', 'postgresql://placeholder')
    monkeypatch.setenv('REDFORGE_AUDIT_SQLITE', 'local.db')
    with pytest.raises(RuntimeError, match='only one'):
        audit_backend()


def test_postgres_selected(monkeypatch):
    monkeypatch.setenv('REDFORGE_ENV', 'production')
    monkeypatch.setenv('REDFORGE_AUDIT_POSTGRES_URL', 'postgresql://placeholder')
    monkeypatch.delenv('REDFORGE_AUDIT_SQLITE', raising=False)
    assert audit_backend()[0] == 'postgresql'

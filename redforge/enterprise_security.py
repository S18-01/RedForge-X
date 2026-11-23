"""Optional local API-key controls for enterprise endpoints.

Set REDFORGE_ENTERPRISE_KEYS to a JSON object mapping key IDs to
{"sha256": "<hex>", "role": "admin|analyst|viewer"}.
When unset, enterprise endpoints remain open for local development.
This is not a replacement for a production identity provider.
"""
import hashlib
import hmac
import json
import os
import sqlite3
from collections import deque
from datetime import datetime, timezone
from threading import Lock

from fastapi import HTTPException, Request

_LOCK = Lock()
_EVENTS = deque(maxlen=500)
_ROLES = {'viewer': 0, 'analyst': 1, 'admin': 2}


def _config():
    raw = os.getenv('REDFORGE_ENTERPRISE_KEYS', '').strip()
    if not raw:
        return None
    try:
        keys = json.loads(raw)
        if not isinstance(keys, dict) or not keys:
            raise ValueError('Keys must be a nonempty object')
        for item in keys.values():
            if not isinstance(item, dict) or item.get('role') not in _ROLES:
                raise ValueError('Invalid role')
            digest = item.get('sha256')
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                raise ValueError('Expected lowercase SHA-256 hex digest')
        return keys
    except (ValueError, TypeError) as exc:
        raise RuntimeError('Invalid REDFORGE_ENTERPRISE_KEYS configuration') from exc


def authenticate(request: Request, required_role: str = 'viewer'):
    keys = _config()
    if keys is None:
        if os.getenv('REDFORGE_ENV', 'development').lower() != 'development':
            raise HTTPException(503, 'Enterprise authentication must be configured outside development')
        return {'identity': 'local-development', 'role': 'admin', 'auth_mode': 'disabled'}
    supplied = request.headers.get('x-redforge-api-key', '')
    if not supplied:
        raise HTTPException(401, 'Enterprise API key required')
    digest = hashlib.sha256(supplied.encode()).hexdigest()
    for identity, entry in keys.items():
        if hmac.compare_digest(digest, entry['sha256']):
            if _ROLES[entry['role']] < _ROLES[required_role]:
                raise HTTPException(403, 'Insufficient role')
            return {'identity': identity, 'role': entry['role'], 'auth_mode': 'api-key'}
    raise HTTPException(401, 'Invalid enterprise API key')


def audit_backend():
    """Return configured audit backend; production must use durable storage."""
    pg_url = os.getenv('REDFORGE_AUDIT_POSTGRES_URL', '').strip()
    sqlite_path = os.getenv('REDFORGE_AUDIT_SQLITE', '').strip()
    if pg_url and sqlite_path:
        raise RuntimeError('Configure only one audit backend')
    if pg_url:
        return 'postgresql', pg_url
    if sqlite_path:
        if os.getenv('REDFORGE_ENV', 'development').lower() != 'development':
            raise RuntimeError('Production audit storage must use PostgreSQL')
        return 'sqlite', sqlite_path
    if os.getenv('REDFORGE_ENV', 'development').lower() != 'development':
        raise RuntimeError('Durable PostgreSQL audit storage required outside development')
    return 'memory', None


def record(identity: str, path: str, status: int):
    event = {'timestamp': datetime.now(timezone.utc).isoformat(), 'identity': identity,
             'path': path, 'status': status}
    backend, location = audit_backend()
    with _LOCK:
        if backend == 'postgresql':
            pg_url = location
            from redforge.enterprise_audit_pg import append
            append(pg_url, event)
        elif backend == 'sqlite':
            with sqlite3.connect(location, timeout=5) as connection:
                connection.execute('CREATE TABLE IF NOT EXISTS enterprise_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, identity TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL)')
                connection.execute('INSERT INTO enterprise_audit(timestamp, identity, path, status) VALUES (?, ?, ?, ?)', (event['timestamp'], identity, path, status))
        _EVENTS.append(event)


def events():
    backend, location = audit_backend()
    with _LOCK:
        if backend == 'postgresql':
            from redforge.enterprise_audit_pg import recent
            return recent(location)
        if backend == 'sqlite':
            with sqlite3.connect(location, timeout=5) as connection:
                connection.execute('CREATE TABLE IF NOT EXISTS enterprise_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, identity TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL)')
                rows = connection.execute('SELECT timestamp, identity, path, status FROM enterprise_audit ORDER BY id DESC LIMIT 500').fetchall()
                return [dict(zip(('timestamp', 'identity', 'path', 'status'), row)) for row in rows]
        return list(reversed(_EVENTS))

"""Optional PostgreSQL audit store. Use a dedicated least-privilege database user.

Configured with REDFORGE_AUDIT_POSTGRES_URL (SQLAlchemy postgresql+psycopg URL).
The store is append-only through this module; schema creation is explicit.
"""
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

DDL = """CREATE TABLE IF NOT EXISTS enterprise_audit (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 timestamp TIMESTAMPTZ NOT NULL,
 identity TEXT NOT NULL,
 path TEXT NOT NULL,
 status INTEGER NOT NULL CHECK (status BETWEEN 100 AND 599)
)"""


def _engine(url: str):
    parsed = make_url(url)
    if parsed.get_backend_name() != 'postgresql':
        raise ValueError('Audit URL must use PostgreSQL')
    return create_engine(url, pool_pre_ping=True, connect_args={'connect_timeout': 5})


def initialize(url: str):
    with _engine(url).begin() as connection:
        connection.execute(text(DDL))


def append(url: str, event: dict):
    with _engine(url).begin() as connection:
        connection.execute(text('INSERT INTO enterprise_audit(timestamp, identity, path, status) VALUES (:timestamp, :identity, :path, :status)'), event)


def recent(url: str, limit: int = 500):
    if not 1 <= limit <= 500:
        raise ValueError('limit must be between 1 and 500')
    with _engine(url).connect() as connection:
        rows = connection.execute(text('SELECT timestamp, identity, path, status FROM enterprise_audit ORDER BY id DESC LIMIT :limit'), {'limit': limit}).mappings().all()
    return [{**dict(row), 'timestamp': row['timestamp'].isoformat()} for row in rows]

import sqlite3
from pathlib import Path
from .models import Host, Service

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS imports (sha256 TEXT PRIMARY KEY, source TEXT NOT NULL, imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS hosts (address TEXT PRIMARY KEY, hostname TEXT);
CREATE TABLE IF NOT EXISTS services (host_address TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, name TEXT, product TEXT, version TEXT, PRIMARY KEY(host_address, port, protocol), FOREIGN KEY(host_address) REFERENCES hosts(address));
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, host_address TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL, evidence_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, source TEXT NOT NULL, sha256 TEXT NOT NULL, detail TEXT NOT NULL);
"""

def connect(path: str | Path) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn

def store_nmap(conn: sqlite3.Connection, hosts: list[Host], services: list[Service], digest: str) -> bool:
    with conn:
        inserted = conn.execute("INSERT OR IGNORE INTO imports (sha256, source) VALUES (?, 'nmap')", (digest,)).rowcount
        if not inserted:
            return False
        for host in hosts:
            conn.execute("INSERT INTO hosts (address, hostname) VALUES (?, ?) ON CONFLICT(address) DO UPDATE SET hostname=COALESCE(excluded.hostname, hosts.hostname)", (host.address, host.hostname))
        for service in services:
            conn.execute("INSERT INTO services (host_address, port, protocol, name, product, version) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(host_address,port,protocol) DO UPDATE SET name=excluded.name, product=excluded.product, version=excluded.version", (service.host_address, service.port, service.protocol, service.name, service.product, service.version))
    return True

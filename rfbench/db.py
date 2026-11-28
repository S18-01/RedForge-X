"""SQLite storage."""
from __future__ import annotations

import json
import sqlite3
import weakref

from .models import Finding, Host, Service

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(ip TEXT PRIMARY KEY, hostname TEXT, os TEXT);
CREATE TABLE IF NOT EXISTS services(ip TEXT, port INTEGER, proto TEXT, name TEXT, product TEXT, version TEXT,
    PRIMARY KEY(ip, port, proto));
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, ip TEXT, port INTEGER, tag TEXT, title TEXT, cves TEXT,
    cvss REAL, evidence TEXT, confidence REAL, status TEXT, product TEXT, version TEXT);
CREATE TABLE IF NOT EXISTS rejected(ip TEXT, source TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, label TEXT, payload TEXT);
CREATE TABLE IF NOT EXISTS ledger(seq INTEGER PRIMARY KEY, ts TEXT, kind TEXT, payload TEXT, prev TEXT, hash TEXT);
"""


class _Conn(sqlite3.Connection):
    """Subclass only so connections can be weakly referenced (sqlite3.Connection itself cannot)."""


_OPEN = weakref.WeakSet()  # every SQLite connection ever opened. A dropped Store keeps its connection (and the file) open until cyclic GC runs,
# which Windows will not forgive when a file is deleted or moved; the CLI closes the connections a command created.


def open_connections():
    return set(_OPEN)


def close_opened_since(before):
    for c in list(_OPEN):
        if c not in before:
            try:
                c.close()
            except sqlite3.Error:
                pass


class Store:
    def __init__(self, path=":memory:"):
        self.conn = sqlite3.connect(path, factory=_Conn)
        _OPEN.add(self.conn)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def commit(self):
        self.conn.commit()

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    # hosts / services
    def upsert_host(self, h: Host):
        cur = self.conn.execute("SELECT hostname, os FROM hosts WHERE ip=?", (h.ip,)).fetchone()
        if cur:
            hostname = h.hostname or cur["hostname"]
            os_ = h.os or cur["os"]
            self.conn.execute("UPDATE hosts SET hostname=?, os=? WHERE ip=?", (hostname, os_, h.ip))
        else:
            self.conn.execute("INSERT INTO hosts VALUES(?,?,?)", (h.ip, h.hostname, h.os))

    def upsert_service(self, s: Service):
        cur = self.conn.execute(
            "SELECT name, product, version FROM services WHERE ip=? AND port=? AND proto=?", (s.ip, s.port, s.proto)
        ).fetchone()
        if cur:
            self.conn.execute(
                "UPDATE services SET name=?, product=?, version=? WHERE ip=? AND port=? AND proto=?",
                (s.name or cur["name"], s.product or cur["product"], s.version or cur["version"], s.ip, s.port, s.proto),
            )
        else:
            self.conn.execute("INSERT INTO services VALUES(?,?,?,?,?,?)", (s.ip, s.port, s.proto, s.name, s.product, s.version))

    def hosts(self):
        return [Host(r["ip"], r["hostname"] or "", r["os"] or "") for r in self.conn.execute("SELECT * FROM hosts ORDER BY ip")]

    def services(self):
        return [
            Service(r["ip"], r["port"], r["proto"], r["name"] or "", r["product"] or "", r["version"] or "")
            for r in self.conn.execute("SELECT * FROM services ORDER BY ip, port")
        ]

    # findings
    @staticmethod
    def _row_to_finding(r):
        return Finding(
            id=r["id"], ip=r["ip"], port=r["port"], tag=r["tag"], title=r["title"], cves=json.loads(r["cves"]),
            cvss=r["cvss"], evidence=json.loads(r["evidence"]), confidence=r["confidence"], status=r["status"],
            product=r["product"] or "", version=r["version"] or "",
        )

    def get_finding(self, fid):
        r = self.conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        return self._row_to_finding(r) if r else None

    def findings(self):
        return [self._row_to_finding(r) for r in self.conn.execute("SELECT * FROM findings ORDER BY ip, port, tag, id")]

    def put_finding(self, f: Finding):
        self.conn.execute(
            "INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (f.id, f.ip, f.port, f.tag, f.title, json.dumps(sorted(f.cves)), f.cvss, json.dumps(f.evidence), f.confidence,
             f.status, f.product, f.version),
        )

    def set_status(self, fid, status):
        self.conn.execute("UPDATE findings SET status=? WHERE id=?", (status, fid))

    def add_rejected(self, ip, source, reason):
        self.conn.execute("INSERT INTO rejected VALUES(?,?,?)", (ip, source, reason))

    def rejected(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM rejected")]

    # snapshots
    def add_snapshot(self, label, payload, ts):
        cur = self.conn.execute("INSERT INTO snapshots(ts, label, payload) VALUES(?,?,?)", (ts, label, json.dumps(payload, sort_keys=True)))
        self.conn.commit()
        return cur.lastrowid

    def snapshots(self):
        return [dict(id=r["id"], ts=r["ts"], label=r["label"]) for r in self.conn.execute("SELECT id, ts, label FROM snapshots ORDER BY id")]

    def get_snapshot(self, sid=None):
        if sid in (None, "latest"):
            r = self.conn.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        else:
            r = self.conn.execute("SELECT * FROM snapshots WHERE id=?", (int(sid),)).fetchone()
        if r is None:
            return None
        return {"id": r["id"], "ts": r["ts"], "label": r["label"], **json.loads(r["payload"])}

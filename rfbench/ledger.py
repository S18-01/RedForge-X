"""Append-only, hash-chained evidence ledger (tamper-evident, not tamper-proof)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64


def _canon(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _hash(prev, seq, ts, kind, payload_json):
    return hashlib.sha256(f"{prev}|{seq}|{ts}|{kind}|{payload_json}".encode()).hexdigest()


def append(store, kind, payload, ts=None):
    last = store.conn.execute("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
    seq = (last["seq"] + 1) if last else 1
    prev = last["hash"] if last else GENESIS
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    pj = _canon(payload)
    h = _hash(prev, seq, ts, kind, pj)
    store.conn.execute("INSERT INTO ledger VALUES(?,?,?,?,?,?)", (seq, ts, kind, pj, prev, h))
    store.commit()
    return seq, h


def entries(store):
    return [dict(r) for r in store.conn.execute("SELECT * FROM ledger ORDER BY seq")]


def verify(store):
    """Return (ok, first_bad_seq_or_None, count)."""
    prev = GENESIS
    rows = entries(store)
    for expected_seq, r in enumerate(rows, start=1):
        if r["seq"] != expected_seq or r["prev"] != prev:
            return False, r["seq"], len(rows)
        if _hash(prev, r["seq"], r["ts"], r["kind"], r["payload"]) != r["hash"]:
            return False, r["seq"], len(rows)
        prev = r["hash"]
    return True, None, len(rows)

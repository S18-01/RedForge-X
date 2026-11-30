"""Compare two scans of the same target: what is new, what was fixed, what is unchanged.

Pure Python (no database), so it can be tested directly. A finding is identified by
(host, component, vulnerability); the same triple in two scans is the same finding.
"""
from __future__ import annotations


def finding_key(f: dict):
    return (f["host"], f.get("component") or "", f["vulnerability"])


def pick_previous(scans):
    """scans: list of {"id", "when", "hosts": set} newest first. Return (latest, previous) or (latest, None).

    The previous scan is the most recent earlier one that covers at least one of the same hosts or images,
    so a scan of one image is never compared with a scan of a different one."""
    if not scans:
        return None, None
    latest = scans[0]
    for older in scans[1:]:
        if latest["hosts"] & older["hosts"]:
            return latest, older
    return latest, None


def compare(previous: list, current: list, limit: int = 25) -> dict:
    """previous/current: lists of {"host", "component", "vulnerability", "title", "severity"?}.

    Only hosts present in BOTH scans are compared, so a host that was simply not scanned the second time
    is not reported as "fixed"."""
    shared = {f["host"] for f in previous} & {f["host"] for f in current}
    prev = {finding_key(f): f for f in previous if f["host"] in shared}
    cur = {finding_key(f): f for f in current if f["host"] in shared}
    new = [cur[k] for k in cur if k not in prev]
    fixed = [prev[k] for k in prev if k not in cur]
    kept = [k for k in cur if k in prev]
    def short(f):
        return {"host": f["host"], "component": f.get("component") or "", "vulnerability": f["vulnerability"],
                "title": f.get("title") or ""}
    return {
        "hosts_compared": sorted(shared),
        "new_count": len(new),
        "fixed_count": len(fixed),
        "unchanged_count": len(kept),
        "new": [short(f) for f in sorted(new, key=lambda f: finding_key(f))[:limit]],
        "fixed": [short(f) for f in sorted(fixed, key=lambda f: finding_key(f))[:limit]],
    }

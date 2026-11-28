"""Threat alerts: which of YOUR findings are being exploited right now.

A finding becomes an alert when its CVE is on the CISA Known Exploited Vulnerabilities (KEV) list,
has a public Metasploit module, or has a high EPSS score (estimated chance of exploitation in the
next 30 days). Each alert says what is affected and which fix in the plan removes it.

Pure functions only (no database, no network), so it is easy to test. The daily job in
scripts/daily_alerts.py does the downloading, the diffing against yesterday and the notifying.
"""
from __future__ import annotations

from .dbadapter import findings_from_rows
from .startup import build_fixes

EPSS_THRESHOLD = 0.5   # alert when the estimated 30-day exploitation chance is at least 50%
EPSS_JUMP = 0.2        # re-alert when it rises by at least 20 points since we last told you


def _reasons(row, epss_threshold):
    out = []
    if row["kev"]:
        out.append("Known exploited: listed in CISA's Known Exploited Vulnerabilities catalog")
    if row["msf"]:
        out.append("A public Metasploit exploit module exists")
    if row["epss"] >= epss_threshold:
        out.append(f"EPSS {row['epss']:.0%}: high estimated chance of exploitation in the next 30 days")
    return out


def _is_new(row, before):
    if before is None:
        return True
    if row["kev"] and not before.get("kev"):
        return True
    if row["msf"] and not before.get("msf"):
        return True
    return row["epss"] - before.get("epss", 0.0) >= EPSS_JUMP


def compute_alerts(rows, cfg, state=None, epss_threshold=EPSS_THRESHOLD):
    """Return {"current": [...], "new": [...], "state": {...}, "summary": {...}}.

    current: every active threat in your findings right now.
    new:     the ones that are new or have got worse since `state` (what a notification should say).
    state:   pass it back in next time. `None` means first run, so everything counts as new.
    """
    findings = findings_from_rows(rows, cfg)
    fixes = build_fixes(findings, cfg)

    fix_for = {}
    for rank, item in enumerate(fixes, 1):
        for cve in item.cves:
            fix_for.setdefault(cve.upper(), (rank, item.title, item.where))

    by_cve = {}
    for f in findings:
        for cve in f.cves:
            by_cve.setdefault(cve.upper(), []).append(f)

    previous = (state or {}).get("alerted", {})
    current, new = [], []
    alerted = {}
    for cve in sorted(by_cve):
        row = cfg.intel.get(cve)
        if row is None:
            continue
        why = _reasons(row, epss_threshold)
        if not why:
            continue
        hit = fix_for.get(cve)
        alert = {
            "cve": cve,
            "severity": "critical" if (row["kev"] or row["msf"]) else "high",
            "reasons": why,
            "epss": round(row["epss"], 4),
            "kev": bool(row["kev"]),
            "msf": bool(row["msf"]),
            "finding_count": len(by_cve[cve]),
            "assets": sorted({f.ip.removeprefix("artifact:") for f in by_cve[cve]})[:5],
            "fix": {"rank": hit[0], "title": hit[1]} if hit else None,
        }
        current.append(alert)
        alerted[cve] = {"kev": alert["kev"], "msf": alert["msf"], "epss": alert["epss"]}
        if state is None or _is_new(row, previous.get(cve)):
            new.append(alert)

    order = lambda a: (not a["kev"], not a["msf"], -a["epss"], a["cve"])  # noqa: E731
    current.sort(key=order)
    new.sort(key=order)
    return {
        "current": current,
        "new": new,
        "state": {"alerted": alerted},
        "summary": {
            "active_threats": len(current),
            "known_exploited": sum(a["kev"] for a in current),
            "cves_checked": len(by_cve),
            "new_since_last_run": len(new),
        },
    }


def format_message(alerts, limit=10):
    """Plain-text notification (works for Slack, Teams and generic webhooks)."""
    if not alerts:
        return "RedForge X: no new threats against your findings."
    lines = [f"RedForge X: {len(alerts)} new threat{'s' if len(alerts) != 1 else ''} against your findings"]
    for a in alerts[:limit]:
        tag = "KNOWN EXPLOITED" if a["kev"] else ("PUBLIC EXPLOIT" if a["msf"] else f"EPSS {a['epss']:.0%}")
        where = ", ".join(a["assets"][:2]) or "unknown asset"
        fix = f" Fix #{a['fix']['rank']}: {a['fix']['title']}" if a["fix"] else ""
        lines.append(f"- [{tag}] {a['cve']} on {where} ({a['finding_count']} finding"
                     f"{'s' if a['finding_count'] != 1 else ''}).{fix}")
    if len(alerts) > limit:
        lines.append(f"...and {len(alerts) - limit} more. Open the dashboard for the full list.")
    return "\n".join(lines)

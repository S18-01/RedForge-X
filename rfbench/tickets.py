"""Turn the fix plan into tickets: a CSV any tracker can import, or Jira-style issue payloads.

Pure Python. Nothing here contacts Jira or any other service: it only builds the text. To create the issues,
post each payload to your own Jira (`POST /rest/api/2/issue`) with your own credentials.
"""
from __future__ import annotations

import csv
import io

CSV_COLUMNS = ["rank", "summary", "priority", "kind", "where", "findings", "cves", "effort_hours", "automation",
               "description"]


def _priority(share: float, rank: int) -> str:
    if rank <= 3 or share >= 0.05:
        return "Highest"
    if rank <= 10 or share >= 0.02:
        return "High"
    return "Medium"


def _description(fix: dict) -> str:
    lines = [f"Why this first: {w}" for w in fix.get("why", [])[:3]]
    lines += ["", "Steps:"] + [f"{n}. {s}" for n, s in enumerate(fix.get("steps", []), 1)]
    lines += ["", f"Verify: {fix.get('verify', '')}"]
    auto = fix.get("automation") or {}
    lines += ["", f"Handling: {auto.get('mode', 'guided')}. {auto.get('reason', '')}"]
    return "\n".join(lines).strip()


def _row(fix: dict) -> dict:
    return {
        "rank": fix["rank"], "summary": fix["title"],
        "priority": _priority(fix.get("share_of_total_risk", 0), fix["rank"]),
        "kind": fix.get("kind", ""), "where": "; ".join(fix.get("where", [])),
        "findings": fix.get("finding_count", 0), "cves": "; ".join(fix.get("cves", [])),
        "effort_hours": fix.get("effort_hours", ""), "automation": (fix.get("automation") or {}).get("mode", ""),
        "description": _description(fix),
    }


def _safe_cell(v):
    """Stop spreadsheet apps from running a cell as a formula (CSV injection)."""
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(plan: dict) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for fix in plan.get("fixes", []):
        w.writerow({k: _safe_cell(v) for k, v in _row(fix).items()})
    return buf.getvalue()


def to_jira(plan: dict, project_key: str = "SEC") -> list:
    out = []
    for fix in plan.get("fixes", []):
        r = _row(fix)
        out.append({"fields": {
            "project": {"key": project_key},
            "summary": r["summary"][:250],
            "description": r["description"],
            "issuetype": {"name": "Task"},
            "priority": {"name": r["priority"]},
            "labels": ["redforge", f"fix-{fix.get('kind', 'fix').replace(' ', '-')}"],
        }})
    return out

import csv
import io

from rfbench.tickets import to_csv, to_jira


def plan():
    return {"fixes": [
        {"rank": 1, "title": "=HYPERLINK(\"x\") Upgrade libssl3", "kind": "package upgrade", "where": ["img:1"],
         "finding_count": 12, "cves": ["CVE-1"], "effort_hours": 1.5, "share_of_total_risk": 0.09,
         "why": ["Known exploited"], "steps": ["Update it", "Redeploy"], "verify": "Rescan",
         "automation": {"mode": "auto", "reason": "Safe."}},
        {"rank": 15, "title": "Remove telnet", "kind": "patch/config", "where": ["10.0.0.5"],
         "finding_count": 1, "cves": [], "effort_hours": 0.5, "share_of_total_risk": 0.001,
         "why": [], "steps": ["Disable"], "verify": "Rescan", "automation": {"mode": "guided", "reason": "Manual."}}]}


def test_csv_blocks_formula_injection_and_keeps_rows():
    rows = list(csv.DictReader(io.StringIO(to_csv(plan()))))
    assert len(rows) == 2 and rows[0]["summary"].startswith("'=")
    assert rows[0]["priority"] == "Highest" and rows[1]["priority"] == "Medium"
    assert "1. Update it" in rows[0]["description"]


def test_jira_payload_shape():
    issues = to_jira(plan(), "ABC")
    f = issues[0]["fields"]
    assert f["project"]["key"] == "ABC" and f["issuetype"]["name"] == "Task" and "redforge" in f["labels"]
    assert len(issues) == 2

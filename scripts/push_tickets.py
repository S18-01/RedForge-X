"""Send the top fixes to GitHub Issues or Jira. Shows what it would send unless you add --send.

    python scripts/push_tickets.py github --repo OWNER/REPO --top 10            # preview
    python scripts/push_tickets.py github --repo OWNER/REPO --top 10 --send

Tokens: GITHUB_TOKEN (needs Issues write), or JIRA_EMAIL and JIRA_TOKEN with --jira-url and --project for Jira.
The API address defaults to http://127.0.0.1:8060; if access keys are on, set REDFORGE_API_KEY.
Fixes already sent are remembered in tickets_sent.json, so a second run does not create duplicates.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rfbench.ticket_push import github_issue, push_github, push_jira, unsent  # noqa: E402


def load_plan(api, top):
    if not api.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        sys.exit("API address must be https (or a local address)")
    headers = {"x-redforge-api-key": os.environ["REDFORGE_API_KEY"]} if os.environ.get("REDFORGE_API_KEY") else {}
    with urllib.request.urlopen(urllib.request.Request(f"{api}/api/fix-plan?top={top}", headers=headers), timeout=60) as r:  # noqa: S310
        return json.load(r)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", choices=["github", "jira"])
    ap.add_argument("--repo", help="GitHub OWNER/REPO")
    ap.add_argument("--jira-url", help="e.g. https://yourcompany.atlassian.net")
    ap.add_argument("--project", default="SEC", help="Jira project key")
    ap.add_argument("--api", default="http://127.0.0.1:8060")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--state", default="tickets_sent.json")
    ap.add_argument("--send", action="store_true", help="actually create the tickets")
    a = ap.parse_args()

    state_path = Path(a.state)
    sent = set(json.loads(state_path.read_text())) if state_path.exists() else set()
    fixes = unsent(load_plan(a.api, a.top)["fixes"], sent)
    print(f"{len(fixes)} fix(es) not yet sent")
    if not fixes:
        return
    if not a.send:
        for f in fixes:
            print(f"- would create: {github_issue(f)['title'] if a.target == 'github' else f['title']}")
        print("Preview only. Add --send to create them.")
        return
    if a.target == "github":
        if not a.repo or not os.environ.get("GITHUB_TOKEN"):
            sys.exit("need --repo and the GITHUB_TOKEN environment variable")
        done = push_github(a.repo, os.environ["GITHUB_TOKEN"], fixes)
    else:
        if not (a.jira_url and os.environ.get("JIRA_EMAIL") and os.environ.get("JIRA_TOKEN")):
            sys.exit("need --jira-url and the JIRA_EMAIL and JIRA_TOKEN environment variables")
        done = push_jira(a.jira_url, os.environ["JIRA_EMAIL"], os.environ["JIRA_TOKEN"], a.project, fixes)
    sent |= {i for i, _ in done}
    state_path.write_text(json.dumps(sorted(sent)))
    for fid, ref in done:
        print(f"created {ref}  ({fid})")


if __name__ == "__main__":
    main()

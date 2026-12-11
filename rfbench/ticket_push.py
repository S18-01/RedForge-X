"""Create tickets from the fix plan in GitHub Issues or Jira.

Each fix is sent once: ids of fixes already sent are kept in a small state file, so running it daily does not
create duplicates. Tokens come from environment variables only, never from the command line.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .tickets import to_jira

UA = "RedForgeX-tickets/1.0"


def _check_url(url: str, allow_http_local: bool = False):
    u = urlparse(url)
    local = u.hostname in ("127.0.0.1", "localhost")
    if u.scheme != "https" and not (allow_http_local and local and u.scheme == "http"):
        raise ValueError("Only https URLs are allowed")


def _post(url: str, headers: dict, payload: dict, allow_http_local: bool = False):
    _check_url(url, allow_http_local)
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # nosec B310  # noqa: S310 (https enforced above)
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:  # never include request headers (they hold the token)
        raise RuntimeError(f"{url.split('?')[0]} answered HTTP {e.code}: {e.read()[:200].decode('utf-8', 'replace')}") from None


def github_issue(fix: dict) -> dict:
    jira = to_jira({"fixes": [fix]})[0]["fields"]
    return {"title": f"[RedForge] {jira['summary']}"[:250], "body": jira["description"] + f"\n\n_Priority: {jira['priority']['name']}. Fix id: `{fix['id']}`_",
            "labels": ["security", "redforge"]}


def push_github(repo: str, token: str, fixes: list, base: str = "https://api.github.com", allow_http_local: bool = False):
    out = []
    for fix in fixes:
        r = _post(f"{base}/repos/{repo}/issues", {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
                  github_issue(fix), allow_http_local)
        out.append((fix["id"], r.get("html_url", "")))
    return out


def push_jira(base: str, email: str, token: str, project: str, fixes: list, allow_http_local: bool = False):
    auth = base64.b64encode(f"{email}:{token}".encode()).decode()
    out = []
    for fix in fixes:
        payload = to_jira({"fixes": [fix]}, project)[0]
        r = _post(f"{base.rstrip('/')}/rest/api/2/issue", {"Authorization": f"Basic {auth}"}, payload, allow_http_local)
        out.append((fix["id"], r.get("key", "")))
    return out


def unsent(fixes: list, sent_ids: set) -> list:
    return [f for f in fixes if f["id"] not in sent_ids]

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from rfbench.ticket_push import github_issue, push_github, push_jira, unsent

FIX = {"rank": 1, "id": "pkg:img:libssl3", "title": "Upgrade libssl3 in img", "kind": "package upgrade", "where": ["img"],
       "finding_count": 3, "cves": ["CVE-1"], "effort_hours": 1, "share_of_total_risk": 0.1, "why": ["Known exploited"],
       "steps": ["Update"], "verify": "Rescan", "automation": {"mode": "auto", "reason": "Safe."}}


@pytest.fixture
def server():
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, dict(self.headers), body))
            code = 401 if "bad" in self.headers.get("Authorization", "") else 201
            self.send_response(code); self.end_headers()
            self.wfile.write(json.dumps({"html_url": "http://x/1", "key": "SEC-1"}).encode())

        def log_message(self, *a):
            pass

    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}", seen
    s.shutdown()


def test_github_issue_creates_with_token_header(server):
    base, seen = server
    out = push_github("o/r", "tok", [FIX], base=base, allow_http_local=True)
    assert out == [("pkg:img:libssl3", "http://x/1")]
    path, headers, body = seen[0]
    assert path == "/repos/o/r/issues" and headers["Authorization"] == "Bearer tok"
    assert body["title"].startswith("[RedForge] ") and "pkg:img:libssl3" in body["body"]


def test_jira_issue_uses_basic_auth_and_project(server):
    base, seen = server
    assert push_jira(base, "a@b.c", "tok", "ABC", [FIX], allow_http_local=True) == [("pkg:img:libssl3", "SEC-1")]
    path, headers, body = seen[0]
    assert path == "/rest/api/2/issue" and headers["Authorization"].startswith("Basic ")
    assert body["fields"]["project"]["key"] == "ABC"


def test_error_does_not_leak_token(server):
    base, _ = server
    with pytest.raises(RuntimeError) as e:
        push_github("o/r", "bad-secret-token", [FIX], base=base, allow_http_local=True)
    assert "bad-secret-token" not in str(e.value) and "401" in str(e.value)


def test_plain_http_to_remote_host_refused():
    with pytest.raises(ValueError):
        push_github("o/r", "t", [FIX], base="http://example.com")


def test_unsent_skips_already_sent():
    assert unsent([FIX], {"pkg:img:libssl3"}) == [] and unsent([FIX], set()) == [FIX]
    assert github_issue(FIX)["labels"] == ["security", "redforge"]

"""Read-only local JSON API + report viewer (standard library only).

Binds to 127.0.0.1 by default and has NO authentication: do not expose it. GET only; no endpoint changes state.
The analysis is computed once at start-up, so every response is consistent with the report.
"""
from __future__ import annotations

import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import fixes as fx
from . import report as report_mod
from .voi import next_checks
from .webapp import APP_HTML, APP_JS

API_CSP = "default-src 'none'; frame-ancestors 'none'"
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"
APP_CSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
MAX_WHATIF = 60


def build_payloads(an):
    base, steps = fx.plan(an.sim, an.fixes, max_steps=6)
    cut, eff, note = fx.min_effort_cut(an.model, an.fixes)
    full = report_mod.json_export(an, steps, base, cut, eff)
    with tempfile.TemporaryDirectory() as d:
        path = report_mod.build_html(an, steps, base, cut, eff, os.path.join(d, "r.html"))
        with open(path, "rb") as fh:
            html = fh.read()
    _, checks = next_checks(an, top=10)
    return {
        "/api/summary": {k: full[k] for k in ("engagement", "runs", "seed", "correlation", "expected_loss", "jewels", "ledger_ok")},
        "/api/findings": full["findings"],
        "/api/plan": {"quick_wins": full["quick_wins"], "complete_cut": full["complete_cut"], "note": note},
        "/api/next-checks": [{"finding": c.finding_id, "host": c.host, "port": c.port, "tag": c.tag, "confidence": round(c.confidence, 3),
                              "expected_shift": round(c.shift, 1), "method": c.method, "cost_h": c.cost_h} for c in checks],
        "/healthz": {"ok": True},
    }, html


def make_server(an, host="127.0.0.1", port=8765, allow_remote=False):
    if host not in ("127.0.0.1", "localhost", "::1") and not allow_remote:
        raise ValueError("refusing to bind a non-loopback address without --allow-remote (the API has no authentication)")
    payloads, html = build_payloads(an)
    by_id = {f.id: f for f in an.fixes}
    payloads["/api/fixes"] = [{"id": f.id, "name": f.name, "kind": f.kind, "effort": f.effort} for f in an.fixes]
    base_eval = an.sim.evaluate()

    def whatif(ids):
        sel = [by_id[i] for i in ids]
        mask, blocked = fx.combine(sel)
        after = an.sim.evaluate(mask, blocked)
        rows = []
        for s in an.sim.sims:
            for j in an.model.jewels:
                rows.append({"persona": s.persona.name, "jewel": j.name, "before": base_eval.per_persona[s.persona.name].p(j.name)[0],
                             "after": after.per_persona[s.persona.name].p(j.name)[0]})
        return {"fixes": ids, "effort_h": sum(f.effort for f in sel), "before": base_eval.loss_mean, "after": after.loss_mean, "jewels": rows}

    class H(BaseHTTPRequestHandler):
        server_version = "redforge"

        def _send(self, code, body, ctype, csp):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            path = u.path
            if path in ("/", "/report"):
                return self._send(200, html, "text/html; charset=utf-8", PAGE_CSP)
            if path == "/app":
                return self._send(200, APP_HTML.encode(), "text/html; charset=utf-8", APP_CSP)
            if path == "/app.js":
                return self._send(200, APP_JS.encode(), "application/javascript; charset=utf-8", APP_CSP)
            if path == "/api/whatif":
                ids = [x for v in parse_qs(u.query).get("fix", []) for x in v.split(",") if x]
                if not ids or len(ids) > MAX_WHATIF or any(i not in by_id for i in ids):
                    return self._send(400, b'{"error":"fix must list 1-60 known fix ids (see /api/fixes)"}', "application/json", API_CSP)
                return self._send(200, json.dumps(whatif(ids)).encode(), "application/json", API_CSP)
            if path in payloads:
                return self._send(200, json.dumps(payloads[path]).encode(), "application/json", API_CSP)
            self._send(404, b'{"error":"not found"}', "application/json", API_CSP)

        def _deny(self):
            self._send(405, b'{"error":"read-only API"}', "application/json", API_CSP)

        do_POST = do_PUT = do_DELETE = do_PATCH = _deny

        def log_message(self, *a):
            pass

    return ThreadingHTTPServer((host, port), H)

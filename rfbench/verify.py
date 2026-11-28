"""Fix-verification loop: claim -> targeted recheck -> verified_closed | still open | regressed.

Only a fixed nmap command template is ever executed (no shell, validated IP and script id, scope-checked).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile

from . import ledger
from .parsers import nmap as nmap_parser

SCRIPT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,60}$")


class VerifyError(RuntimeError):
    pass


def claim_fix(store, finding_id, note=""):
    f = store.get_finding(finding_id)
    if f is None:
        raise VerifyError(f"unknown finding {finding_id}")
    store.set_status(finding_id, "fix_claimed")
    store.commit()
    ledger.append(store, "fix_claimed", {"finding": finding_id, "ip": f.ip, "tag": f.tag, "note": note})
    return f


def build_command(finding, port, script):
    ipaddress.ip_address(finding.ip)  # raises on garbage
    if not SCRIPT_RE.match(script):
        raise VerifyError(f"refusing suspicious script id {script!r}")
    return ["nmap", "-Pn", "-p", str(int(port)), "--script", script, "-oX", "-", finding.ip]


def verify(store, eng, cfg, finding_id, result_xml=None, runner=None, allow_intrusive=False):
    """Recheck one finding. `result_xml` lets you verify offline from an exported Nmap run."""
    f = store.get_finding(finding_id)
    if f is None:
        raise VerifyError(f"unknown finding {finding_id}")
    eng.require_scope(f.ip)  # scope guard: never touch anything outside the engagement
    script, info = cfg.classifier.nse_for_tag(f.tag)
    if not script:
        ledger.append(store, "verify_manual_required", {"finding": f.id, "tag": f.tag})
        return {"finding": f.id, "outcome": "manual", "message": f"no automated check for tag '{f.tag}'; verify manually", "status": f.status}
    port = f.port or info["port"]
    cmd = build_command(f, port, script)
    if result_xml is None and info.get("intrusive") and not allow_intrusive:
        ledger.append(store, "verify_blocked", {"finding": f.id, "script": script, "reason": "intrusive script without --allow-intrusive"})
        raise VerifyError(f"{script} is an intrusive Nmap script (it attempts an exploit or a login). Re-run with --allow-intrusive only "
                          f"if your rules of engagement allow it, or verify offline with --result <exported nmap xml>.")
    cleanup = None
    if result_xml is None:
        if shutil.which("nmap") is None and runner is None:
            raise VerifyError("nmap not found; install it or pass --result with an exported nmap XML")
        run = runner or (lambda c: subprocess.run(c, capture_output=True, text=True, timeout=180, shell=False).stdout)
        raw = run(cmd)
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as tmp:
            tmp.write(raw)
            result_xml = cleanup = tmp.name
    try:
        outs = nmap_parser.script_outputs(result_xml, f.ip, port, script)
        with open(result_xml, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
    finally:
        if cleanup:
            os.unlink(cleanup)
    prev = f.status
    if outs is None:
        outcome, status = "inconclusive", prev
        msg = "host not up in recheck result; status unchanged"
    elif not outs:
        outcome, status = "inconclusive", prev
        msg = f"script {script} produced no output for port {port}; status unchanged"
    elif any(info["re"].search(o) for o in outs):
        outcome = "still_vulnerable"
        status = "regressed" if prev == "verified_closed" else "detected"
        msg = "vulnerable state still present" if prev != "verified_closed" else "REGRESSION: previously closed, vulnerable again"
    else:
        outcome, status = "closed", "verified_closed"
        msg = "check no longer reports a vulnerable state"
    store.set_status(f.id, status)
    store.commit()
    ledger.append(store, "verify", {"finding": f.id, "ip": f.ip, "tag": f.tag, "command": cmd, "result_sha256": digest,
                                    "outcome": outcome, "previous_status": prev, "new_status": status})
    return {"finding": f.id, "outcome": outcome, "message": msg, "status": status, "previous": prev, "command": cmd}

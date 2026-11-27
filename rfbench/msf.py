"""Metasploit integration, CHECK-ONLY.

* `build_resource_script` writes an .rc file that only detects: scanner modules are `run` (they just probe),
  exploit modules get the `check` command. The script never contains `exploit`, and `run` is emitted only for
  modules the catalog marks as scanners. Every host is IP-validated and scope-checked.
* `import_check_output` reads an msfconsole log, turns positive results into `safe_check` evidence (confidence
  up), and turns a negative result on a finding someone claimed to have fixed into a verified closure.

Nothing here launches Metasploit. You review the script and run it yourself, in scope.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re

from . import ledger
from .engagement import EngagementError
from .ingest import combine_confidence

LINE = re.compile(r"^\s*\[(?P<s>[+\-*!])\]\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?\s+-\s+(?P<msg>.*?)\s*$")
USE = re.compile(r"\buse\s+((?:auxiliary|exploit)/\S+)")
NEG = re.compile(r"not vulnerable|not exploitable|appears to be safe|is safe|cannot be exploited|does not appear to be vulnerable", re.I)
POS = re.compile(r"\bvulnerable\b|is exploitable|appears to be vulnerable", re.I)


def build_resource_script(store, eng, cfg):
    """Return (script_text, included: list[(finding_id, ip, module)], skipped: list[(finding_id, reason)])."""
    groups, included, skipped = {}, [], []
    for f in store.findings():
        chk = cfg.classifier.msf_check(f.tag)
        if not chk:
            continue
        if f.status == "verified_closed":
            skipped.append((f.id, "already verified closed"))
            continue
        try:
            ipaddress.ip_address(f.ip)
        except ValueError:
            skipped.append((f.id, "not an IP address"))
            continue
        if not eng.in_scope(f.ip):
            skipped.append((f.id, "outside authorized scope"))
            continue
        port = f.port or chk["port"]
        groups.setdefault((chk["module"], chk["mode"], port, f.tag), []).append(f.ip)
        included.append((f.id, f.ip, chk["module"]))
    lines = [
        "# RedForge X: CHECK-ONLY Metasploit resource script",
        f"# Engagement: {eng.name}. Review before running, and run only against authorized targets.",
        "# Scanner modules are `run` (detection only); exploit modules use `check`. This file never launches an exploit.",
        "# Confirm module names with `search` in your msfconsole; then save the output and run: rfbench msf-import <log>",
        "setg VERBOSE true",
        "",
    ]
    for (module, mode, port, tag), ips in sorted(groups.items()):
        lines += [f"# {tag}: {len(set(ips))} host(s)", f"use {module}", f"set RHOSTS {' '.join(sorted(set(ips)))}", f"set RPORT {int(port)}",
                  "run" if mode == "scanner" else "check", ""]
    lines.append("exit")
    return "\n".join(lines) + "\n", included, skipped


def import_check_output(store, eng, cfg, path, tag=None):
    with open(path, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8", errors="replace")
    priors, cap = cfg.settings["confidence_priors"], cfg.settings["confidence_cap"]
    res = {"positive": 0, "negative": 0, "closed": 0, "unmatched": 0, "out_of_scope": 0, "created": 0}
    by_module = {c["module"]: t for t, c in cfg.classifier.msf.items()}
    context_tag = None
    for line in text.splitlines():
        u = USE.search(line)
        if u:
            context_tag = by_module.get(u.group(1))  # result lines do not name the module; the preceding `use` line does
        m = LINE.match(line)
        if not m:
            continue
        ip, port, msg, sev = m["ip"], int(m["port"]) if m["port"] else None, m["msg"], m["s"]
        negative = bool(NEG.search(msg))
        positive = (not negative) and bool(POS.search(msg)) and sev in ("+", "*")
        if not positive and not negative:
            continue
        if not eng.in_scope(ip):
            res["out_of_scope"] += 1
            continue
        t = tag or context_tag or cfg.classifier.msf_tag_for_output(msg)
        if t is None:
            res["unmatched"] += 1
            continue
        cands = [f for f in store.findings() if f.ip == ip and f.tag == t and (port is None or f.port in (None, port))]
        if negative:
            res["negative"] += 1
            for f in cands:
                if f.status == "fix_claimed":
                    store.set_status(f.id, "verified_closed")
                    store.commit()
                    ledger.append(store, "verify", {"finding": f.id, "ip": ip, "tag": t, "via": "metasploit", "outcome": "closed",
                                                    "previous_status": "fix_claimed", "new_status": "verified_closed", "log_sha256": digest})
                    res["closed"] += 1
            continue
        res["positive"] += 1
        ev = {"source": "msf", "type": "safe_check", "detail": msg[:200]}
        if cands:
            f = cands[0]
            if not any(e["source"] == "msf" for e in f.evidence):
                f.evidence.append(ev)
        else:
            if port is None:
                res["unmatched"] += 1
                res["positive"] -= 1
                continue
            from .ingest import finding_id
            from .models import Finding
            f = Finding(finding_id(ip, port, t, msg), ip, port, t, msg[:120], [], None, [ev], 0.0)
            res["created"] += 1
        f.confidence = combine_confidence([e["type"] for e in f.evidence], priors, cap)
        store.put_finding(f)
    store.commit()
    ledger.append(store, "msf_import", {"log_sha256": digest, **res})
    return res

"""Standards-based exports: DefectDojo Generic Findings JSON and CycloneDX 1.5 VEX.

Both formats evolve; validate the output with your DefectDojo version / the CycloneDX CLI before depending on it.
"""
from __future__ import annotations

from datetime import datetime, timezone

from . import __version__

VEX_STATE = {"verified_closed": "resolved", "fix_claimed": "in_triage", "regressed": "exploitable"}


def _sev(f):
    if f.cvss is not None:
        return "Critical" if f.cvss >= 9 else "High" if f.cvss >= 7 else "Medium" if f.cvss >= 4 else "Low"
    return "Medium"


def _verified(f):
    return any(e["type"] in ("safe_check", "burp_certain", "nmap_nse", "pcap") for e in f.evidence)


def defectdojo(an):
    cat = an.cfg.fixes.get("tags", {})
    out = []
    for f in an.store.findings():
        if f.tag == "untagged":
            continue
        fixname = cat.get(f.tag, {}).get("name", "")
        host = an.name(f.ip)
        out.append({
            "title": f"{f.title} [{host}{':' + str(f.port) if f.port else ''}]",
            "date": datetime.now(timezone.utc).date().isoformat(),
            "severity": _sev(f),
            "description": f"{f.title}\n\nHost: {host}\nTag: {f.tag}\nEvidence: {', '.join(f.evidence_types)}\n"
                           f"RedForge confidence: {f.confidence:.2f}\nStatus: {f.status}",
            "mitigation": fixname,
            "cve": f.cves[0] if f.cves else None,
            "component_name": host,
            "unique_id_from_tool": f.id,
            "vuln_id_from_tool": f.tag,
            "active": f.status != "verified_closed",
            "verified": _verified(f),
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "tags": ["redforge", f.tag],
        })
    return {"findings": out}


def cyclonedx_vex(an):
    hosts = {}
    for h in an.store.hosts():
        hosts[h.ip] = {"type": "device", "bom-ref": f"host-{h.ip}", "name": h.hostname or h.ip, "description": h.ip}
    vulns = []
    for f in an.store.findings():
        if f.tag == "untagged":
            continue
        hosts.setdefault(f.ip, {"type": "device", "bom-ref": f"host-{f.ip}", "name": f.ip, "description": f.ip})
        state = VEX_STATE.get(f.status) or ("exploitable" if f.confidence >= 0.9 else "in_triage")
        for vid in (f.cves or [f"REDFORGE-{f.id}"]):
            v = {"id": vid,
                 "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{vid}"} if vid.startswith("CVE-") else {"name": "RedForge X"},
                 "description": f.title,
                 "analysis": {"state": state, "detail": f"RedForge confidence {f.confidence:.2f}; evidence: {', '.join(f.evidence_types)}; status {f.status}"},
                 "affects": [{"ref": f"host-{f.ip}"}]}
            if f.cvss is not None:
                v["ratings"] = [{"score": f.cvss, "method": "other"}]
            vulns.append(v)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "tools": {"components": [{"type": "application", "name": "redforge-x", "version": __version__}]}},
            "components": sorted(hosts.values(), key=lambda c: c["bom-ref"]), "vulnerabilities": vulns}

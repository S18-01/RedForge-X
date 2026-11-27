"""Trivy JSON report (`trivy image --format json -o trivy.json IMAGE`, also `fs` and `repo` reports).

Trivy scans artifacts (images, folders), not hosts. Each artifact becomes a pseudo-host named `artifact:<name>`
so it can sit in the same database. Package vulnerabilities carry no network position, so they are listed and
prioritized (KEV / EPSS / CVSS) but do not create attack-path edges unless you add rules for them.
Scope: authorize the artifact by name in the engagement file (`authorized: ["myapp*"]`) or run with --no-engagement.
"""
from __future__ import annotations

import json

from ..models import Host, RawFinding, Service

SEV_SKIP = {"UNKNOWN", ""}
SEV_CVSS = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 3.0}  # used only when Trivy gives no CVSS


def _cvss(v):
    best = None
    for src in (v.get("CVSS") or {}).values():
        for k in ("V3Score", "V2Score"):
            s = src.get(k)
            if isinstance(s, (int, float)) and (best is None or s > best):
                best = float(s)
    return best


def parse(path, clf):
    with open(path, "r", encoding="utf-8-sig") as fh:
        try:
            doc = json.load(fh)
        except json.JSONDecodeError as e:
            raise ValueError(f"{path}: not JSON ({e.msg}); expected `trivy ... --format json` output")
    if not isinstance(doc, dict) or "Results" not in doc and "ArtifactName" not in doc:
        raise ValueError(f"{path}: not a Trivy JSON report (no ArtifactName/Results)")
    name = str(doc.get("ArtifactName") or "unknown")
    ip = f"artifact:{name}"
    findings = []
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = str(v.get("Severity", "")).upper()
            if sev in SEV_SKIP:
                continue
            cve = str(v.get("VulnerabilityID", ""))
            pkg, inst, fixed = v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("FixedVersion", "")
            title = f"{cve} in {pkg} {inst}".strip()
            detail = f"{pkg} {inst}; " + (f"fixed in {fixed}" if fixed else "no fix released yet")
            tag = clf.tag_for(v.get("Title") or title, [cve] if cve.startswith("CVE-") else []) or "untagged"
            findings.append(RawFinding(ip, None, tag, title, "trivy", "trivy",
                                       cves=[cve.upper()] if cve.upper().startswith("CVE-") else [],
                                       cvss=_cvss(v) or SEV_CVSS.get(sev), product=pkg, version=inst, detail=detail[:200]))
    host = Host(ip, name)
    return ([host] if findings else []), [], findings

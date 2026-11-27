"""Nessus .nessus (v2) parser. Works on exported files, so Nessus Essentials is enough."""
from __future__ import annotations

import ipaddress

from ..models import Host, RawFinding, Service
from .xmlsafe import ET


def _txt(el, tag):
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def parse(path, clf):
    root = ET.parse(path).getroot()
    hosts, services, findings = [], [], []
    for rh in root.iter("ReportHost"):
        props = {}
        for t in rh.findall("HostProperties/tag"):
            props[t.get("name")] = (t.text or "").strip()
        ip = props.get("host-ip")
        if not ip:
            try:
                ipaddress.ip_address(rh.get("name", ""))
                ip = rh.get("name")
            except ValueError:
                continue
        credentialed = props.get("Credentialed_Scan", "").lower() == "true"
        hosts.append(Host(ip, props.get("host-fqdn") or props.get("hostname", ""), props.get("operating-system", "")))
        for it in rh.findall("ReportItem"):
            port = int(it.get("port", "0"))
            proto = it.get("protocol", "tcp")
            if port:
                services.append(Service(ip, port, proto, it.get("svc_name", "")))
            sev = int(it.get("severity", "0"))
            if sev < 1:
                continue
            title = it.get("pluginName", "")
            cves = [(c.text or "").strip().upper() for c in it.findall("cve") if c.text]
            cvss = _txt(it, "cvss3_base_score") or _txt(it, "cvss_base_score")
            tag = clf.tag_for(title, cves) or "untagged"
            findings.append(
                RawFinding(
                    ip, port or None, tag, title, "nessus",
                    "nessus_credentialed" if credentialed else "nessus_remote",
                    cves=cves, cvss=float(cvss) if cvss else None,
                    detail=(_txt(it, "plugin_output") or _txt(it, "synopsis"))[:200],
                )
            )
    return hosts, services, findings

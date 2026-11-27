"""Burp Suite XML issue export (Target > Site map > Report issues > XML, or Dashboard > Issue activity)."""
from __future__ import annotations

from urllib.parse import urlparse

from ..models import Host, RawFinding, Service
from .xmlsafe import ET

CONF_TYPE = {"certain": "burp_certain", "firm": "burp_firm", "tentative": "burp_tentative"}


def _txt(el, tag):
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def parse(path, clf):
    root = ET.parse(path).getroot()
    if root.tag != "issues":
        raise ValueError("not a Burp XML issue export (root element should be <issues>)")
    hosts, services, findings = {}, {}, []
    for it in root.findall("issue"):
        sev = _txt(it, "severity").lower()
        if sev in ("", "information", "info"):
            continue
        h = it.find("host")
        ip = (h.get("ip") if h is not None else "") or ""
        url = (h.text or "").strip() if h is not None else ""
        if not ip:
            continue  # cannot place the issue on a host without an IP
        u = urlparse(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        name = _txt(it, "name")
        path_ = _txt(it, "path")
        tag = clf.burp_tag(name) or clf.tag_for(name, []) or "untagged"
        etype = CONF_TYPE.get(_txt(it, "confidence").lower(), "burp_tentative")
        hosts[ip] = Host(ip, u.hostname if u.hostname and u.hostname != ip else "")
        services[(ip, port)] = Service(ip, port, "tcp", "https" if u.scheme == "https" else "http")
        findings.append(RawFinding(ip, port, tag, f"{name} ({path_})" if path_ else name, "burp", etype,
                                   detail=f"burp {sev}/{_txt(it, 'confidence')} {path_}"[:200]))
    return list(hosts.values()), list(services.values()), findings

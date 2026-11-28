"""Nmap XML (-oX) parser."""
from __future__ import annotations

import re

from ..models import Host, RawFinding, Service
from .xmlsafe import ET

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def parse(path, clf):
    root = ET.parse(path).getroot()
    hosts, services, findings = [], [], []
    for h in root.iter("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        ip = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
        if not ip:
            continue
        hn = h.find("hostnames/hostname")
        om = h.find("os/osmatch")
        hosts.append(Host(ip, hn.get("name") if hn is not None else "", om.get("name") if om is not None else ""))

        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            port = int(p.get("portid"))
            proto = p.get("protocol", "tcp")
            sv = p.find("service")
            name = sv.get("name", "") if sv is not None else ""
            product = sv.get("product", "") if sv is not None else ""
            version = sv.get("version", "") if sv is not None else ""
            services.append(Service(ip, port, proto, name, product, version))

            for b in clf.banner_matches(product, version):
                findings.append(RawFinding(ip, port, b["tag"], b["title"], "nmap", "banner", cves=list(b["cves"]),
                                           product=product, version=version, detail=f"{product} {version}"))
            st_tag = clf.service_tag(name)
            if st_tag:
                findings.append(RawFinding(ip, port, st_tag["tag"], st_tag["title"], "nmap", "observed",
                                           product=product, version=version, detail=f"{name} open on {port}"))
            for sc in p.findall("script"):
                _script(ip, port, sc, clf, findings, product, version)

        for sc in h.findall("hostscript/script"):
            info = clf.nse_info(sc.get("id", ""))
            _script(ip, info["port"] if info else None, sc, clf, findings, "", "")
    return hosts, services, findings


def _script(ip, port, sc, clf, findings, product, version):
    sid = sc.get("id", "")
    out = sc.get("output", "") or ""
    info = clf.nse_info(sid)
    if not info or port is None:
        return
    if info["re"].search(out):
        cves = sorted({c.upper() for c in CVE_RE.findall(out)})
        findings.append(RawFinding(ip, port, info["tag"], info["title"], "nmap", "nmap_nse", cves=cves,
                                   product=product, version=version, detail=f"{sid}: {out.strip()[:200]}"))


def script_outputs(path, ip, port, script_id):
    """Return the output strings of one NSE script for ip:port (used by `verify`). None if the host wasn't up."""
    root = ET.parse(path).getroot()
    found_host = False
    outs = []
    for h in root.iter("host"):
        addrs = [a.get("addr") for a in h.findall("address")]
        if ip not in addrs:
            continue
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        found_host = True
        for p in h.findall("ports/port"):
            if int(p.get("portid")) == port:
                outs += [s.get("output", "") or "" for s in p.findall("script") if s.get("id") == script_id]
        outs += [s.get("output", "") or "" for s in h.findall("hostscript/script") if s.get("id") == script_id]
    return outs if found_host else None

"""Nuclei JSON-lines output (`nuclei -jsonl` in Nuclei v3; older versions wrote JSON lines with `-json`; check your version).

Needs an IP per result (Nuclei writes an `ip` field when it resolved the host, or the host itself is an IP).
Results with no IP are counted and skipped rather than guessed. Informational results are skipped.
"""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse

from ..models import Host, RawFinding, Service

SKIP_SEV = {"info", "unknown", ""}
MAX_LINE = 2_000_000
SEV_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}  # used only when the template gives no CVSS


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _split(target):
    """Return (hostname_or_ip, port or None, scheme) from 'http://h:8080/x' or 'h:22'."""
    t = (target or "").strip()
    u = urlparse(t if "://" in t else "//" + t)
    return u.hostname or "", u.port, (u.scheme or "")


def parse(path, clf):
    hosts, services, findings = {}, {}, []
    skipped = 0
    with open(path, "r", encoding="utf-8-sig") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            if len(line) > MAX_LINE:
                raise ValueError(f"{path}: line {n} is unreasonably long; not a Nuclei JSON-lines file")
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                raise ValueError(f"{path}: line {n} is not JSON; expected Nuclei JSON lines (nuclei -jsonl)")
            if not isinstance(r, dict) or "template-id" not in r:
                raise ValueError(f"{path}: line {n} has no template-id; not Nuclei output")
            info = r.get("info") or {}
            sev = str(info.get("severity", "")).lower()
            if sev in SKIP_SEV:
                continue
            host = r.get("host") or ""
            hname, hport, scheme = _split(r.get("matched-at") or host)
            _, hport2, scheme2 = _split(host)
            ip = r.get("ip") or (hname if _is_ip(hname) else "")
            if not _is_ip(ip):
                skipped += 1
                continue
            port = hport or hport2 or {"https": 443, "http": 80}.get(scheme or scheme2)
            cls = info.get("classification") or {}
            cves = [c.upper() for c in (cls.get("cve-id") or []) if isinstance(c, str)]
            cvss = cls.get("cvss-score")
            name = info.get("name") or r["template-id"]
            tags = info.get("tags") or []
            tags = tags.split(",") if isinstance(tags, str) else tags
            tag = (clf.tag_for(name, cves) or clf.nuclei_tag(r["template-id"] + " " + " ".join(map(str, tags))) or "untagged")
            title = name if tag != "untagged" else f"{name} [{r['template-id']}]"
            hosts[ip] = Host(ip, hname if hname and not _is_ip(hname) else "")
            if port:
                services[(ip, port)] = Service(ip, port, "tcp", "https" if (scheme or scheme2) == "https" else ("http" if (scheme or scheme2) == "http" else ""))
            findings.append(RawFinding(ip, port, tag, title, "nuclei", "nuclei", cves=cves,
                                       cvss=float(cvss) if cvss else SEV_CVSS.get(sev),
                                       detail=f"nuclei {sev} {r['template-id']} at {r.get('matched-at', host)}"[:200]))
    parse.last_skipped = skipped
    return list(hosts.values()), list(services.values()), findings


parse.last_skipped = 0

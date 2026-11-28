"""Ingest pipeline: parse -> scope guard -> dedup across tools -> confidence -> store -> ledger."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from . import ledger
from .models import Finding
from .parsers import burp as burp_parser
from .parsers import nessus as nessus_parser
from .parsers import nmap as nmap_parser
from .parsers import nuclei as nuclei_parser
from .parsers import pcap as pcap_parser
from .parsers import trivy as trivy_parser

PARSERS = {"nmap": nmap_parser.parse, "nessus": nessus_parser.parse, "burp": burp_parser.parse, "pcap": pcap_parser.parse,
           "nuclei": nuclei_parser.parse, "trivy": trivy_parser.parse}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def finding_id(ip, port, tag, title):
    key = tag if tag != "untagged" else "untagged-" + hashlib.sha1((title or "").encode(), usedforsecurity=False).hexdigest()[:6]
    return "F-" + hashlib.sha1(f"{ip}|{port or 0}|{key}".encode(), usedforsecurity=False).hexdigest()[:8]


def combine_confidence(evidence_types, priors, cap):
    """Noisy-OR over distinct evidence types."""
    q = 1.0
    for t in set(evidence_types):
        q *= 1.0 - priors.get(t, 0.5)
    return min(cap, 1.0 - q)


@dataclass
class Summary:
    files: list = field(default_factory=list)
    hosts: int = 0
    services: int = 0
    raw_findings: int = 0
    findings: int = 0
    duplicates_merged: int = 0
    out_of_scope: int = 0
    untagged: int = 0


def ingest(store, inputs, eng, cfg):
    """inputs: list of (kind, path) with kind in {'nmap','nessus','burp','pcap'}."""
    priors = cfg.settings["confidence_priors"]
    cap = cfg.settings["confidence_cap"]
    summary = Summary()
    merged = {}  # id -> Finding
    seen_hosts, seen_services = set(), set()

    for kind, path in inputs:
        if kind not in PARSERS:
            raise ValueError(f"unknown input kind {kind!r}")
        digest = sha256_file(path)
        hosts, services, raws = PARSERS[kind](path, cfg.classifier)
        in_scope_ips, rejected = set(), set()
        for h in hosts:
            if eng.in_scope(h.ip, h.hostname):
                in_scope_ips.add(h.ip)
                store.upsert_host(h)
                seen_hosts.add(h.ip)
            else:
                rejected.add(h.ip)
        for ip in sorted(rejected):
            store.add_rejected(ip, kind, "outside authorized scope")
        summary.out_of_scope += len(rejected)
        for s in services:
            if s.ip in in_scope_ips:
                store.upsert_service(s)
                seen_services.add((s.ip, s.port, s.proto))
        kept = 0
        for r in raws:
            if r.ip not in in_scope_ips:
                continue
            kept += 1
            fid = finding_id(r.ip, r.port, r.tag, r.title)
            f = merged.get(fid) or store.get_finding(fid)
            ev = {"source": r.source, "type": r.evidence_type, "detail": r.detail}
            if f is None:
                f = Finding(fid, r.ip, r.port, r.tag, r.title, sorted(set(r.cves)), r.cvss, [ev], 0.0,
                            product=r.product, version=r.version)
            else:
                summary.duplicates_merged += 1
                f.cves = sorted(set(f.cves) | set(r.cves))
                if r.cvss is not None:
                    f.cvss = max(f.cvss or 0.0, r.cvss)
                if not any(e["source"] == ev["source"] and e["type"] == ev["type"] for e in f.evidence):
                    f.evidence.append(ev)
                if r.cves and not any(c in f.title for c in r.cves) and r.source == "nessus":
                    f.title = r.title or f.title
                f.product = f.product or r.product
                f.version = f.version or r.version
            merged[fid] = f
        summary.raw_findings += kept
        summary.files.append({"kind": kind, "path": str(path), "sha256": digest, "hosts": len(in_scope_ips),
                              "findings": kept, "rejected_hosts": sorted(rejected)})

    for f in merged.values():
        if f.cvss is None and f.cves:
            f.cvss = cfg.intel.cvss(f.cves)
        f.confidence = combine_confidence([e["type"] for e in f.evidence], priors, cap)
        if f.tag == "untagged":
            summary.untagged += 1
        store.put_finding(f)
    store.commit()
    summary.hosts, summary.services, summary.findings = len(seen_hosts), len(seen_services), len(merged)
    ledger.append(store, "ingest", {"engagement": eng.name, "files": summary.files, "findings": summary.findings,
                                    "duplicates_merged": summary.duplicates_merged, "out_of_scope_hosts": summary.out_of_scope})
    return summary

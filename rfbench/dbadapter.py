"""Turn rows from the RedForge database (Nessus / Nuclei / Trivy imports) into engine findings.

The API stores one row per scanner finding. The engine wants merged findings with evidence types, so this
rebuilds them the same way the file-based ingest does: same finding ids, same cross-tool merge, same confidence.
Rows are plain dicts so this module needs neither SQLAlchemy nor a database to be tested.
"""
from __future__ import annotations

import re
import threading

from .ingest import combine_confidence, finding_id
from .models import Finding

SEV_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}
SKIP_SEV = {"info", "informational", "unknown", ""}
TRIVY_EV = re.compile(r"Package: (?P<pkg>.*?); Installed: (?P<inst>.*?); Fixed: (?P<fixed>.*)$")


def _source(plugin_id):
    p = (plugin_id or "").upper()
    if p.startswith("TRIVY:"):
        return "trivy"
    if p.startswith("NUCLEI:"):
        return "nuclei"
    return "nessus"


def _cves(row):
    v = row.get("cves") or []
    return [c.upper() for c in v if isinstance(c, str)]


def _raw(row, clf):
    """Return (ip, port, tag, title, source, evidence_type, cves, cvss, product, version, detail) or None to skip."""
    src = _source(row.get("plugin_id"))
    sev = str(row.get("severity") or "").lower()
    cves = _cves(row)
    cvss = row.get("cvss_score") or SEV_CVSS.get(sev)
    if src == "trivy":
        m = TRIVY_EV.search(row.get("evidence") or "")
        pkg = m.group("pkg") if m else ""
        inst = m.group("inst") if m else ""
        fixed = m.group("fixed").strip() if m else ""
        fixed = "" if fixed.lower().startswith("not available") else fixed
        cve = cves[0] if cves else (row.get("plugin_id") or "").rsplit(":", 1)[-1]
        target = re.sub(r"\s*\([^)]*\)\s*$", "", row.get("host_address") or "unknown")  # drop " (debian 9.5)"
        title = f"{cve} in {pkg} {inst}".strip()
        tag = clf.tag_for(row.get("title") or title, cves) or "untagged"
        detail = f"{pkg} {inst}; " + (f"fixed in {fixed}" if fixed else "no fix released yet")
        if "Kind: lang;" in (row.get("evidence") or ""):
            detail += "; language package"
        return (f"artifact:{target}", None, tag, title, "trivy", "trivy", cves, cvss, pkg, inst, detail[:200])
    if sev in SKIP_SEV:
        return None
    if src == "nuclei":
        tid = (row.get("plugin_id") or "").split(":", 1)[-1]
        name = row.get("title") or tid
        tag = clf.tag_for(name, cves) or clf.nuclei_tag(tid) or "untagged"
        title = name if tag != "untagged" else f"{name} [{tid}]"
        port = row.get("port") or None
        url = f"{row['host_address']}:{port}" if port else row["host_address"]
        return (row["host_address"], port, tag, title, "nuclei", "nuclei", cves, cvss, "", "",
                f"nuclei {sev} {tid} at {url}"[:200])
    title = row.get("title") or row.get("plugin_id") or ""
    tag = clf.tag_for(title, cves) or "untagged"
    return (row["host_address"], row.get("port") or None, tag, title, "nessus", "nessus_remote", cves, cvss, "", "",
            (row.get("plugin_id") or "")[:200])


def findings_from_rows(rows, cfg):
    """Merge database rows into engine findings (same dedup and confidence rules as file ingest)."""
    priors = cfg.settings["confidence_priors"]
    cap = cfg.settings["confidence_cap"]
    merged = {}
    for row in rows:
        r = _raw(row, cfg.classifier)
        if r is None:
            continue
        ip, port, tag, title, source, etype, cves, cvss, product, version, detail = r
        fid = finding_id(ip, port, tag, title)
        ev = {"source": source, "type": etype, "detail": detail}
        f = merged.get(fid)
        if f is None:
            merged[fid] = Finding(fid, ip, port, tag, title, sorted(set(cves)), cvss, [ev], 0.0,
                                  product=product, version=version)
            continue
        f.cves = sorted(set(f.cves) | set(cves))
        if cvss is not None:
            f.cvss = max(f.cvss or 0.0, cvss)
        if not any(e["source"] == ev["source"] and e["type"] == ev["type"] for e in f.evidence):
            f.evidence.append(ev)
        f.product = f.product or product
        f.version = f.version or version
    for f in merged.values():
        if f.cvss is None and f.cves:
            f.cvss = cfg.intel.cvss(f.cves)
        f.confidence = combine_confidence([e["type"] for e in f.evidence], priors, cap)
    return list(merged.values())


_ENGINE_CACHE = {"key": None, "cfg": None, "value": None}
_ENGINE_LOCK = threading.Lock()


def _rows_key(rows):
    return tuple((r.get("finding_id"), r.get("plugin_id"), r.get("severity"), r.get("cvss_score"),
                  tuple(r.get("cves") or ()), r.get("host_address"), r.get("port"), hash(r.get("evidence") or ""))
                 for r in rows)


def engine_from_rows(rows, cfg):
    """(findings, fixes) for these rows. The result is reused while the rows and settings are unchanged, so one
    dashboard page that asks for the plan and the alerts does the heavy work once, not several times."""
    from .startup import build_fixes

    key = _rows_key(rows)
    with _ENGINE_LOCK:
        if _ENGINE_CACHE["key"] == key and _ENGINE_CACHE["cfg"] is cfg:
            return _ENGINE_CACHE["value"]
    findings = findings_from_rows(rows, cfg)
    value = (findings, build_fixes(findings, cfg))
    with _ENGINE_LOCK:
        _ENGINE_CACHE.update(key=key, cfg=cfg, value=value)
    return value


def plan_from_rows(rows, cfg, top=10):
    """Rank fixes for the given rows. Returns a JSON-ready dict."""
    from .remediate import classify
    from .startup import NOTE

    findings, items = engine_from_rows(rows, cfg)
    total = sum(i.score for i in items) or 1.0
    out = []
    for rank, i in enumerate(items[:top], 1):
        out.append({
            "rank": rank,
            "id": i.id,
            "title": i.title,
            "kind": i.kind,
            "where": i.where[:10],
            "finding_count": len(i.findings),
            "cves": i.cves[:10],
            "risk_reduced": round(i.score, 3),
            "share_of_total_risk": round(i.score / total, 3),
            "effort_hours": round(i.effort, 2),
            "why": i.why,
            "steps": i.steps,
            "verify": i.verify,
            "automation": {**{k: v for k, v in classify(i).items() if k != "image"},
                           "command": f'python scripts/auto_fix.py --apply --fix "{i.id}"'},
        })
    return {
        "finding_count": len(findings),
        "fix_count": len(items),
        "shown": len(out),
        "note": NOTE,
        "fixes": out,
    }

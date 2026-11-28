"""Turns scanner output into capability tags the attack rules understand."""
from __future__ import annotations

import re


class Classifier:
    def __init__(self, classify_cfg, banners_cfg):
        self.tags = []
        for t in classify_cfg.get("tags", []):
            self.tags.append(
                {
                    "tag": t["tag"],
                    "cves": {c.upper() for c in t.get("cves", [])},
                    "title_re": [re.compile(p) for p in t.get("title_re", [])],
                }
            )
        self.nse = {}
        for script, d in (classify_cfg.get("nse") or {}).items():
            self.nse[script] = {**d, "re": re.compile(d["positive"])}
        self.service_tags = classify_cfg.get("service_tags", [])
        self.nuclei = [{"tag": n["tag"], "re": re.compile(n["template_re"])} for n in classify_cfg.get("nuclei", [])]
        self.burp = [{"tag": b["tag"], "re": re.compile(b["name_re"])} for b in classify_cfg.get("burp", [])]
        self.owasp_map = dict(classify_cfg.get("owasp", {}))
        self.msf = dict(classify_cfg.get("msf_checks", {}))
        self.msf_out = [{"re": re.compile(m["re"]), "tag": m["tag"]} for m in classify_cfg.get("msf_output_tags", [])]
        self.banners = []
        for b in banners_cfg or []:
            self.banners.append({**b, "p": re.compile(b["product_re"]), "v": re.compile(b["version_re"])})

    def tag_for(self, title, cves):
        cves = {c.upper() for c in (cves or [])}
        for t in self.tags:
            if t["cves"] & cves:
                return t["tag"]
            if any(r.search(title or "") for r in t["title_re"]):
                return t["tag"]
        return None

    def nse_info(self, script_id):
        return self.nse.get(script_id)

    def nse_for_tag(self, tag):
        for script, d in self.nse.items():
            if d["tag"] == tag:
                return script, d
        return None, None

    def banner_matches(self, product, version):
        out = []
        for b in self.banners:
            if b["p"].search(product or "") and b["v"].search(version or ""):
                out.append(b)
        return out

    def service_tag(self, service_name):
        for s in self.service_tags:
            if s["service"] == (service_name or "").lower():
                return s
        return None

    def burp_tag(self, issue_name):
        for b in self.burp:
            if b["re"].search(issue_name or ""):
                return b["tag"]
        return None

    def owasp(self, tag):
        return self.owasp_map.get(tag)

    def msf_check(self, tag):
        return self.msf.get(tag)

    def msf_tag_for_output(self, text):
        for m in self.msf_out:
            if m["re"].search(text or ""):
                return m["tag"]
        return None

    def nuclei_tag(self, text):
        for n in self.nuclei:
            if n["re"].search(text or ""):
                return n["tag"]
        return None

"""Scale test: time the engine on synthetic data (no database needed).

    python scripts/scale_test.py            # 5k, 20k, 50k rows
    python scripts/scale_test.py 100000     # one custom size

Rows are random but repeatable. They mix Trivy, Nuclei and Nessus findings across many hosts and images,
including duplicates, so the merge step does real work.
"""
from __future__ import annotations

import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rfbench.config import Config  # noqa: E402
from rfbench.dbadapter import _ENGINE_CACHE, plan_from_rows  # noqa: E402


def make_rows(n, seed=7):
    rnd = random.Random(seed)
    pkgs = [f"lib{p}" for p in ("ssl", "xml2", "curl", "expat", "png", "tiff", "z", "gnutls", "krb5", "pcre2", "ssh2", "heif")]
    rows = []
    hosts = max(10, n // 25)
    images = max(5, n // 400)
    for i in range(n):
        kind = rnd.random()
        cve = f"CVE-{rnd.choice([2019, 2021, 2023, 2024, 2025])}-{rnd.randint(1000, 49999)}"
        sev = rnd.choice(["low", "medium", "medium", "high", "high", "critical"])
        if kind < 0.6:
            img = f"registry/app{rnd.randrange(images)}:1.{rnd.randrange(5)}"
            pkg = rnd.choice(pkgs) + str(rnd.randrange(4))
            ver = f"1.{rnd.randrange(9)}.{rnd.randrange(30)}"
            fixed = rnd.choice(["", f"1.{rnd.randrange(9)}.{rnd.randrange(30, 60)}"])
            rows.append({"finding_id": f"t{i}", "plugin_id": f"TRIVY:{pkg}:{cve}", "severity": sev, "cvss_score": None,
                         "cves": [cve], "host_address": f"{img} (debian 12)", "port": 0, "title": f"{cve} in {pkg}",
                         "evidence": f"Target: {img}; Package: {pkg}; Installed: {ver}; Fixed: {fixed or 'Not available'}"})
        elif kind < 0.85:
            h = f"10.{rnd.randrange(8)}.{rnd.randrange(250)}.{rnd.randrange(250)}"
            tid = rnd.choice(["exposed-panel", "cve-2021-41773", "git-config", "default-login", "ssl-weak-cipher"])
            rows.append({"finding_id": f"n{i}", "plugin_id": f"NUCLEI:{tid}", "severity": sev, "cvss_score": None,
                         "cves": [cve] if rnd.random() < 0.3 else [], "host_address": h, "port": rnd.choice([80, 443, 8080]),
                         "title": tid, "evidence": f"Matched URL: http://{h}/"})
        else:
            h = f"10.{rnd.randrange(8)}.{rnd.randrange(250)}.{rnd.randrange(250)}"
            rows.append({"finding_id": f"s{i}", "plugin_id": str(rnd.randrange(10000, 99999)), "severity": sev,
                         "cvss_score": round(rnd.uniform(2, 10), 1), "cves": [cve], "host_address": h,
                         "port": rnd.choice([22, 445, 3389, 443]), "title": f"Plugin finding {cve}", "evidence": ""})
    return rows


def main():
    sizes = [int(a) for a in sys.argv[1:]] or [5000, 20000, 50000]
    cfg = Config.load()
    print(f"{'rows':>8} {'build rows':>11} {'first plan':>11} {'cached plan':>12} {'fixes':>7}")
    for n in sizes:
        t = time.perf_counter(); rows = make_rows(n); gen = time.perf_counter() - t
        _ENGINE_CACHE.update(key=None, cfg=None, value=None)
        t = time.perf_counter(); plan = plan_from_rows(rows, cfg, top=50); first = time.perf_counter() - t
        t = time.perf_counter(); plan_from_rows(rows, cfg, top=50); again = time.perf_counter() - t
        print(f"{n:>8} {gen:>10.2f}s {first:>10.2f}s {again:>11.2f}s {plan.get('fix_count', '?'):>7}")


if __name__ == "__main__":
    main()

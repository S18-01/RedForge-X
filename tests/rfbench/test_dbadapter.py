import unittest

from helpers import ROOT  # noqa: F401
from rfbench import dbadapter
from rfbench.config import Config

CFG = Config.load()


def row(**kw):
    base = dict(finding_id="x", host_address="h", port=0, protocol="tcp", plugin_id="1", title="t", severity="high",
                cvss_score=None, cves=[], description="", solution="", evidence="")
    base.update(kw)
    return base


def trivy_row(pkg, inst, cve, fixed, sev="high", cvss=8.0):
    return row(host_address="vulnerables/web-dvwa (debian 9.5)", port=0, protocol="package",
               plugin_id=f"TRIVY:{pkg}:{cve}", title=f"{cve} bug", severity=sev, cvss_score=cvss, cves=[cve],
               evidence=f"Target: vulnerables/web-dvwa (debian 9.5); Package: {pkg}; Installed: {inst}; Fixed: {fixed}")


class DbAdapter(unittest.TestCase):
    def test_trivy_rows_group_into_one_package_fix(self):
        rows = [trivy_row("openssl", "1.0.1", "CVE-2020-0001", "1.0.2"),
                trivy_row("openssl", "1.0.1", "CVE-2020-0002", "1.0.3"),
                trivy_row("bash", "4.3", "CVE-2020-0003", "Not available", cvss=5.0)]
        plan = dbadapter.plan_from_rows(rows, CFG)
        self.assertEqual(plan["finding_count"], 3)
        self.assertEqual(plan["fix_count"], 2)
        titles = [f["title"] for f in plan["fixes"]]
        self.assertTrue(any("Upgrade openssl to 1.0.3" in t for t in titles))
        self.assertTrue(any("No fix released yet for bash" in t for t in titles))
        self.assertEqual([f["rank"] for f in plan["fixes"]], [1, 2])
        self.assertTrue(plan["note"])

    def test_nuclei_info_skipped_and_cross_tool_merge(self):
        rows = [row(host_address="203.0.113.10", port=80, plugin_id="NUCLEI:CVE-2021-41773",
                    title="Apache path traversal", severity="high", cves=["CVE-2021-41773"]),
                row(host_address="203.0.113.10", port=80, plugin_id="99999", title="Apache path traversal",
                    severity="high", cves=["CVE-2021-41773"], cvss_score=7.5),
                row(host_address="203.0.113.10", port=80, plugin_id="NUCLEI:tech-detect", title="Tech",
                    severity="informational")]
        fs = dbadapter.findings_from_rows(rows, CFG)
        self.assertEqual(len(fs), 1)
        self.assertEqual({e["source"] for e in fs[0].evidence}, {"nuclei", "nessus"})
        self.assertGreater(fs[0].confidence, 0.88)  # two independent tools agree

    def test_empty_database_gives_empty_plan(self):
        plan = dbadapter.plan_from_rows([], CFG)
        self.assertEqual((plan["finding_count"], plan["fix_count"], plan["fixes"]), (0, 0, []))


if __name__ == "__main__":
    unittest.main()


class SameSourcePackages(unittest.TestCase):
    def test_packages_with_identical_cves_become_one_fix(self):
        rows = []
        for pkg in ("php7.0", "php7.0-cli", "libapache2-mod-php7.0"):
            for cve in ("CVE-2020-1001", "CVE-2020-1002", "CVE-2020-1003"):
                rows.append(trivy_row(pkg, "7.0.1", cve, "7.0.2"))
        rows.append(trivy_row("bash", "4.3", "CVE-2020-9999", "4.4"))
        plan = dbadapter.plan_from_rows(rows, CFG)
        self.assertEqual(plan["fix_count"], 2)  # 3 PHP packages -> 1 fix, plus bash
        php = next(f for f in plan["fixes"] if "related packages" in f["title"])
        self.assertEqual(php["finding_count"], 9)
        self.assertIn("libapache2-mod-php7.0", php["steps"][0])

    def test_different_cve_sets_are_not_merged(self):
        rows = [trivy_row("a", "1", "CVE-2020-2001", "2"), trivy_row("a", "1", "CVE-2020-2002", "2"),
                trivy_row("b", "1", "CVE-2020-2001", "2"), trivy_row("b", "1", "CVE-2020-2003", "2")]
        self.assertEqual(dbadapter.plan_from_rows(rows, CFG)["fix_count"], 2)

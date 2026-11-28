import unittest

from helpers import ROOT  # noqa: F401
from rfbench import alerts
from rfbench.config import Config

CFG = Config.load()  # bundled sample intel: CVE-2021-41773 is KEV + Metasploit, epss 0.97


def row(**kw):
    base = dict(finding_id="x", host_address="203.0.113.10", port=80, protocol="tcp", plugin_id="NUCLEI:x",
                title="Apache path traversal", severity="high", cvss_score=7.5, cves=[], description="",
                solution="", evidence="")
    base.update(kw)
    return base


def trivy(pkg, cve, cvss=8.0):
    return row(host_address="web-image (debian 9.5)", port=0, protocol="package", plugin_id=f"TRIVY:{pkg}:{cve}",
               title=f"{cve} bug", cves=[cve], cvss_score=cvss,
               evidence=f"Target: web-image; Package: {pkg}; Installed: 1.0; Fixed: 1.1")


ROWS = [row(cves=["CVE-2021-41773"]), trivy("openssl", "CVE-2099-0001")]  # second CVE has no intel


class Alerts(unittest.TestCase):
    def test_known_exploited_finding_becomes_critical_alert_with_fix(self):
        out = alerts.compute_alerts(ROWS, CFG)
        self.assertEqual(out["summary"]["active_threats"], 1)
        a = out["current"][0]
        self.assertEqual(a["cve"], "CVE-2021-41773")
        self.assertEqual(a["severity"], "critical")
        self.assertTrue(a["kev"] and a["msf"])
        self.assertIn("Known exploited", a["reasons"][0])
        self.assertEqual(a["assets"], ["203.0.113.10"])

    def test_cves_without_intel_do_not_alert(self):
        out = alerts.compute_alerts([trivy("openssl", "CVE-2099-0001")], CFG)
        self.assertEqual(out["summary"]["active_threats"], 0)
        self.assertEqual(out["summary"]["cves_checked"], 1)

    def test_first_run_reports_everything_second_run_reports_nothing(self):
        first = alerts.compute_alerts(ROWS, CFG)
        self.assertEqual(len(first["new"]), 1)
        second = alerts.compute_alerts(ROWS, CFG, state=first["state"])
        self.assertEqual(second["new"], [])
        self.assertEqual(len(second["current"]), 1)

    def test_alert_returns_when_cve_newly_becomes_known_exploited(self):
        before = {"alerted": {"CVE-2021-41773": {"kev": False, "msf": True, "epss": 0.97}}}
        out = alerts.compute_alerts(ROWS, CFG, state=before)
        self.assertEqual(len(out["new"]), 1)

    def test_epss_jump_re_alerts_but_small_change_does_not(self):
        big = {"alerted": {"CVE-2021-41773": {"kev": True, "msf": True, "epss": 0.50}}}
        small = {"alerted": {"CVE-2021-41773": {"kev": True, "msf": True, "epss": 0.95}}}
        self.assertEqual(len(alerts.compute_alerts(ROWS, CFG, state=big)["new"]), 1)
        self.assertEqual(alerts.compute_alerts(ROWS, CFG, state=small)["new"], [])

    def test_message_is_plain_text_and_names_the_threat(self):
        msg = alerts.format_message(alerts.compute_alerts(ROWS, CFG)["new"])
        self.assertIn("CVE-2021-41773", msg)
        self.assertIn("KNOWN EXPLOITED", msg)
        self.assertEqual(alerts.format_message([]), "RedForge X: no new threats against your findings.")


if __name__ == "__main__":
    unittest.main()

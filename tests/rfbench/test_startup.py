import json
import os
import tempfile
import unittest

from helpers import ROOT
from rfbench import cli, startup
from rfbench.config import Config
from rfbench.parsers import nuclei, trivy

EX = ROOT / "rfbench" / "examples" / "startup"
CFG = Config.load()


def tmp(text, name="x"):
    fd, p = tempfile.mkstemp(suffix=name)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


class Parsers(unittest.TestCase):
    def test_nuclei_skips_info_and_no_ip_and_counts(self):
        h, s, f = nuclei.parse(str(EX / "nuclei.jsonl"), CFG.classifier)
        self.assertEqual(len(f), 3)
        self.assertEqual(nuclei.parse.last_skipped, 1)  # the unresolved host
        self.assertEqual({x.ip for x in f}, {"203.0.113.10", "203.0.113.20", "203.0.113.30"})
        self.assertEqual({x.tag for x in f} - {"untagged"}, {"web_rce_apache", "default_creds"})
        self.assertIn(("203.0.113.20", 3000), {(x.ip, x.port) for x in s})

    def test_nuclei_rejects_non_nuclei_and_non_json(self):
        with self.assertRaises(ValueError):
            nuclei.parse(tmp("not json\n"), CFG.classifier)
        with self.assertRaises(ValueError):
            nuclei.parse(tmp('{"foo": 1}\n'), CFG.classifier)

    def test_trivy_skips_unknown_severity_and_null_vulns(self):
        h, s, f = trivy.parse(str(EX / "trivy.json"), CFG.classifier)
        self.assertEqual(len(f), 3)
        self.assertEqual(h[0].ip, "artifact:startup/api:1.4.2")
        self.assertEqual(next(x for x in f if x.product == "libfoo").cvss, 5.0)  # V2 fallback

    def test_trivy_severity_fallback_and_rejects_other_json(self):
        doc = {"ArtifactName": "a", "Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1-1", "PkgName": "p", "InstalledVersion": "1", "Severity": "HIGH"}]}]}
        _, _, f = trivy.parse(tmp(json.dumps(doc)), CFG.classifier)
        self.assertEqual(f[0].cvss, 8.0)
        with self.assertRaises(ValueError):
            trivy.parse(tmp('{"hello": 1}'), CFG.classifier)


class Weekly(unittest.TestCase):
    def setUp(self):
        self.inputs = [("trivy", str(EX / "trivy.json")), ("nuclei", str(EX / "nuclei.jsonl"))]
        self.items = startup.build_fixes(startup.load(self.inputs, CFG), CFG)

    def test_same_cve_in_image_and_live_is_one_fix(self):
        apache = [i for i in self.items if "CVE-2021-41773" in i.cves]
        self.assertEqual(len(apache), 1)
        self.assertTrue(any(w.startswith("live:") for w in apache[0].where))
        self.assertEqual(len(self.items), 5)  # apache(merged), grafana, openssl, redis, libfoo

    def test_ranking_puts_known_exploited_first_and_no_fix_is_stated(self):
        self.assertIn("apache2", self.items[0].title)
        nofix = next(i for i in self.items if "libfoo" in i.title)
        self.assertIn("No fix released", nofix.title)
        up = next(i for i in self.items if "openssl" in i.title)
        self.assertIn("1.1.1n", up.title)
        self.assertNotIn(";", up.title)

    def test_ticket_has_sections_and_nuclei_check_uses_host_not_payload(self):
        t = startup.ticket(next(i for i in self.items if "Grafana" in i.id))
        for part in ("Why now", "What to do", "How to check it is fixed", "rough estimate"):
            self.assertIn(part, t)
        self.assertIn("nuclei -u http://203.0.113.20:3000 -id grafana-default-login", t)
        apache = startup.ticket(self.items[0])
        self.assertNotIn("%2e", apache)

    def test_html_escapes_scanner_text(self):
        doc = {"ArtifactName": "<script>alert(1)</script>", "Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-1", "PkgName": "<b>pkg</b>", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}]}]}
        items = startup.build_fixes(startup.load([("trivy", tmp(json.dumps(doc)))], CFG), CFG)
        page = startup.html_page(items)
        self.assertNotIn("<script>alert(1)", page)
        self.assertNotIn("<b>pkg</b>", page)

    def test_empty_report(self):
        self.assertIn("Nothing to fix", startup.html_page([]))
        self.assertIn("No open findings", startup.markdown([]))

    def test_open_scope_is_opt_in_for_ingest(self):
        from rfbench.engagement import Engagement
        from rfbench.db import Store
        from rfbench.ingest import ingest
        store = Store(":memory:")
        s = ingest(store, [("nuclei", str(EX / "nuclei.jsonl"))], Engagement(name="locked", authorized=["198.51.100.0/24"]), CFG)
        self.assertEqual(s.findings, 0)  # fail-closed engagement still drops everything
        self.assertEqual(s.out_of_scope, 3)


class PullRequest(unittest.TestCase):
    def test_compare_new_fixed_and_artifact_path_ignored(self):
        def rep(name, pkgs):
            return tmp(json.dumps({"ArtifactName": name, "Results": [{"Vulnerabilities": [
                {"VulnerabilityID": c, "PkgName": p, "InstalledVersion": "1", "FixedVersion": "2", "Severity": sev} for c, p, sev in pkgs]}]}))
        base = startup.load([("trivy", rep("/tmp/base", [("CVE-1-1", "a", "HIGH"), ("CVE-2-2", "b", "LOW")]))], CFG)
        head = startup.load([("trivy", rep("/work/head", [("CVE-1-1", "a", "HIGH"), ("CVE-3-3", "c", "CRITICAL")]))], CFG)
        c = startup.compare(base, head, CFG)
        self.assertEqual([f.cves for f in c["new"]], [["CVE-3-3"]])
        self.assertEqual([f.cves for f in c["gone"]], [["CVE-2-2"]])
        self.assertGreater(c["risk_head"], c["risk_base"])
        md = startup.pr_markdown(c, CFG, fail_over=0.1)
        self.assertIn(startup.MARKER, md)
        self.assertIn("FAILED", md)

    def test_cli_gate_exit_codes(self):
        out = tmp("", ".md")
        head = ["--head-trivy", str(EX / "trivy.json")]
        self.assertEqual(cli.main(["pr-comment", *head, "-o", out, "--fail-over", "0.5"]), 1)
        self.assertEqual(cli.main(["pr-comment", *head, "--base-trivy", str(EX / "trivy.json"), "-o", out, "--fail-over", "0.5"]), 0)
        self.assertEqual(cli.main(["pr-comment", "-o", out]), 2)

    def test_cli_weekly_and_ingest_flags(self):
        out = tmp("", ".html")
        self.assertEqual(cli.main(["weekly", "--trivy", str(EX / "trivy.json"), "--nuclei", str(EX / "nuclei.jsonl"), "-o", out]), 0)
        with open(out, encoding="utf-8") as fh:
            self.assertIn("Copy ticket", fh.read())
        self.assertEqual(cli.main(["weekly", "--trivy", tmp("nope"), "-o", out]), 2)
        db = tmp("", ".db")
        os.remove(db)
        self.assertEqual(cli.main(["ingest", "--db", db, "--no-engagement", "--nuclei", str(EX / "nuclei.jsonl")]), 0)


if __name__ == "__main__":
    unittest.main()

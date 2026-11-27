import json
import os
import tempfile
import unittest

from helpers import LAB, SCEN, lab_store
from rfbench import ledger
from rfbench.analysis import Analysis
from rfbench.bench import load_scenario
from rfbench.config import Config
from rfbench.db import Store
from rfbench.engagement import Engagement, EngagementError
from rfbench.fixes import combine, jewels_reachable_worst_case, min_effort_cut, min_fix_sets, plan, whatif
from rfbench.graph import Model
from rfbench.ingest import combine_confidence, ingest
from rfbench.models import Finding, Service
from rfbench.sim import Simulation, wilson
import yaml


class TestIngest(unittest.TestCase):
    def test_dedup_and_confidence(self):
        st, eng, cfg, s = lab_store()
        self.assertEqual(s.hosts, 7)
        self.assertGreater(s.duplicates_merged, 0)
        f = next(x for x in st.findings() if x.tag == "ftp_backdoor")
        # banner + NSE + Nessus all agree on one finding, noisy-OR of three distinct evidence types
        self.assertEqual(f.evidence_types, ["banner", "nessus_remote", "nmap_nse"])
        self.assertAlmostEqual(f.confidence, 1 - (1 - .55) * (1 - .85) * (1 - .75), places=6)
        self.assertEqual(sum(1 for x in st.findings() if x.tag == "ftp_backdoor"), 1)

    def test_banner_only_is_low_confidence(self):
        st, *_ = lab_store()
        f = next(x for x in st.findings() if x.tag == "web_rce_apache" and x.port == 443)
        self.assertEqual(f.evidence_types, ["banner"])
        self.assertAlmostEqual(f.confidence, 0.55)

    def test_same_evidence_type_counts_once(self):
        self.assertAlmostEqual(combine_confidence(["banner", "banner"], {"banner": .5}, .99), .5)
        self.assertEqual(combine_confidence(["a"], {"a": 1.0}, .99), .99)

    def test_scope_guard_drops_out_of_scope(self):
        cfg = Config.load()
        eng = Engagement.load(LAB / "engagement.yaml")
        eng.authorized = ["10.10.1.0/24"]  # shrink scope to the DMZ only
        st = Store()
        s = ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus")], eng, cfg)
        self.assertEqual({h.ip for h in st.hosts()}, {"10.10.1.10", "10.10.1.20"})
        self.assertGreater(s.out_of_scope, 0)
        self.assertTrue(all(not f.ip.startswith("10.10.2") for f in st.findings()))

    def test_scope_fails_closed(self):
        e = Engagement.from_dict({"name": "x"})
        self.assertFalse(e.in_scope("10.0.0.1"))
        e2 = Engagement.from_dict({"authorized": ["10.0.0.0/8"], "excluded": ["10.9.9.9"]})
        self.assertTrue(e2.in_scope("10.1.1.1"))
        self.assertFalse(e2.in_scope("10.9.9.9"))
        self.assertTrue(Engagement.from_dict({"authorized": ["*.lab.local"]}).in_scope("1.2.3.4", "a.lab.local"))
        with self.assertRaises(EngagementError):
            e2.require_scope("192.168.1.1")

    def test_reingest_is_idempotent(self):
        st, eng, cfg, s = lab_store()
        n = len(st.findings())
        ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus")], eng, cfg)
        self.assertEqual(len(st.findings()), n)


class TestLedger(unittest.TestCase):
    def test_chain_and_tamper_detection(self):
        st = Store()
        for i in range(4):
            ledger.append(st, "evt", {"i": i}, ts="2026-01-01T00:00:00+00:00")
        self.assertEqual(ledger.verify(st), (True, None, 4))
        st.conn.execute("UPDATE ledger SET payload=? WHERE seq=2", ('{"i":99}',))
        ok, bad, _ = ledger.verify(st)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_deleted_entry_detected(self):
        st = Store()
        for i in range(3):
            ledger.append(st, "evt", {"i": i})
        st.conn.execute("DELETE FROM ledger WHERE seq=2")
        self.assertFalse(ledger.verify(st)[0])


def tiny(cfg, jewel_host="B", flows=None, findings=None, domains=None, services=None):
    eng = Engagement.from_dict({
        "authorized": ["10.0.0.0/8"],
        "zones": {"internet": [], "z1": ["10.0.1.0/24"], "z2": ["10.0.2.0/24"]},
        "flows": flows if flows is not None else [{"id": "F1", "from": "internet", "to": "z1", "ports": [80]},
                                                  {"id": "F2", "from": "z1", "to": "z2", "ports": [445], "fix_effort": 1}],
        "credential_domains": domains or {},
        "crown_jewels": [{"host": "10.0.2.5", "min_level": "root", "value": 100}],
        "personas": {"targeted": 1.0},
    })
    return eng


def F(fid, ip, port, tag, cves, conf=1.0, product="p", version="1"):
    return Finding(fid, ip, port, tag, tag, cves, 9.0, [{"source": "x", "type": "safe_check", "detail": ""}], conf, product=product, version=version)


class TestModel(unittest.TestCase):
    def setUp(self):
        self.cfg = Config.load()

    def model(self, eng, findings, services=()):
        return Model(eng, findings, list(services), self.cfg.rules, self.cfg.personas, self.cfg)

    def test_chain_requires_reachability(self):
        eng = tiny(self.cfg)
        fs = [F("a", "10.0.1.5", 80, "web_rce_apache", ["CVE-2021-41773"]), F("b", "10.0.2.5", 445, "smbv1_rce", ["CVE-2017-0144"])]
        m = self.model(eng, fs)
        comp, chain = m.worst_case(m.personas[0], chains=True)
        self.assertEqual(comp.get("10.0.2.5"), 2)
        self.assertEqual(len(chain["10.0.2.5"]), 2)
        # blocking the z1->z2 flow cuts the second hop
        comp, _ = m.worst_case(m.personas[0], blocked=frozenset(["F2"]))
        self.assertNotIn("10.0.2.5", comp)

    def test_unreachable_vuln_is_harmless(self):
        eng = tiny(self.cfg, flows=[{"id": "F1", "from": "internet", "to": "z1", "ports": [80]}])
        fs = [F("a", "10.0.1.5", 80, "web_rce_apache", []), F("b", "10.0.2.5", 445, "smbv1_rce", [])]
        m = self.model(eng, fs)
        comp, _ = m.worst_case(m.personas[0])
        self.assertNotIn("10.0.2.5", comp)  # critical finding exists but no route to it

    def test_port_must_match_flow(self):
        eng = tiny(self.cfg)
        fs = [F("a", "10.0.1.5", 8443, "web_rce_apache", []), F("b", "10.0.2.5", 445, "smbv1_rce", [])]
        m = self.model(eng, fs)
        comp, _ = m.worst_case(m.personas[0])
        self.assertEqual(comp, {})  # flow allows 80 only; the vulnerable service is on 8443

    def test_local_privesc_needs_foothold_and_reuse_needs_root(self):
        eng = tiny(self.cfg, domains={"d": ["10.0.1.5", "10.0.2.5"]})
        svc = [Service("10.0.2.5", 445), Service("10.0.1.5", 80)]
        fs = [F("a", "10.0.1.5", 80, "web_rce_apache", []), F("p", "10.0.1.5", None, "local_privesc", ["CVE-2016-5195"])]
        m = self.model(eng, fs, svc)
        comp, _ = m.worst_case(m.personas[0])
        self.assertEqual(comp["10.0.1.5"], 2)       # user via web, root via local privesc
        self.assertEqual(comp.get("10.0.2.5"), 1)   # credential reuse needs root first; grants user only
        fs2 = [F("p", "10.0.1.5", None, "local_privesc", [])]
        comp2, _ = self.model(eng, fs2, svc).worst_case(self.model(eng, fs2, svc).personas[0])
        self.assertEqual(comp2, {})                 # privesc without a foothold does nothing

    def test_skill_gating(self):
        eng = tiny(self.cfg)
        eng.persona_weights = {"opportunist": 1.0}  # skill 0.40 < BlueKeep min_skill 0.6
        fs = [F("r", "10.0.1.5", 3389, "rdp_rce", ["CVE-2019-0708"])]
        eng.flows[0].ports = frozenset([3389])
        m = self.model(eng, fs)
        self.assertEqual(m.instance_p(m.instances[0], m.personas[0]), 0.0)


class TestSimulation(unittest.TestCase):
    def setUp(self):
        self.st, self.eng, self.cfg, _ = lab_store()
        self.an = Analysis(self.st, self.eng, self.cfg, runs=1500, seed=7, rho=0.7)

    def test_deterministic_given_seed(self):
        a = Analysis(self.st, self.eng, self.cfg, runs=800, seed=3).sim.evaluate().loss_mean
        b = Analysis(self.st, self.eng, self.cfg, runs=800, seed=3).sim.evaluate().loss_mean
        c = Analysis(self.st, self.eng, self.cfg, runs=800, seed=4).sim.evaluate().loss_mean
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_wilson_interval(self):
        p, lo, hi = wilson(50, 100)
        self.assertAlmostEqual(p, .5)
        self.assertLess(lo, .5)
        self.assertGreater(hi, .5)
        self.assertEqual(wilson(0, 0), (0.0, 0.0, 0.0))

    def test_fix_only_reduces_risk_and_is_paired(self):
        base = self.an.sim.evaluate().loss_mean
        for fx in self.an.fixes:
            self.assertLessEqual(self.an.sim.evaluate(fx.mask, fx.flows).loss_mean, base + 1e-9, fx.id)

    def test_plan_reduces_monotonically_and_whatif_matches(self):
        base, steps = plan(self.an.sim, self.an.fixes, max_steps=4)
        losses = [base] + [s.loss_after for s in steps]
        self.assertTrue(all(b <= a + 1e-6 for a, b in zip(losses, losses[1:])))
        before, after, _ = whatif(self.an.sim, self.an.fixes, [s.fix.id for s in steps])
        self.assertAlmostEqual(after.loss_mean, steps[-1].loss_after, delta=1.0)

    def test_independence_overstates_risk_with_same_version_hosts(self):
        cfg = self.cfg
        st, eng, _ = load_scenario(SCEN / "s2_flat_same_version", cfg)
        m = Analysis(st, eng, cfg).model
        r0 = Simulation(m, 4000, 1, 0.0).evaluate().loss_mean
        r1 = Simulation(m, 4000, 1, 1.0).evaluate().loss_mean
        self.assertGreater(r0, r1 * 1.1)

    def test_verified_closed_findings_leave_the_model(self):
        before = len(self.an.model.findings)
        fid = next(f.id for f in self.st.findings() if f.tag == "db_blank_password")
        self.st.set_status(fid, "verified_closed")
        an2 = Analysis(self.st, self.eng, self.cfg, runs=500)
        self.assertEqual(len(an2.model.findings), before - 1)


class TestVerify(unittest.TestCase):
    def test_close_regress_and_scope(self):
        from rfbench import verify as v
        st, eng, cfg, _ = lab_store()
        fid = next(f.id for f in st.findings() if f.tag == "db_blank_password")
        v.claim_fix(st, fid)
        r = v.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_still_vulnerable.xml"))
        self.assertEqual((r["outcome"], r["status"]), ("still_vulnerable", "detected"))
        r = v.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_fixed.xml"))
        self.assertEqual(r["status"], "verified_closed")
        r = v.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_still_vulnerable.xml"))
        self.assertEqual(r["status"], "regressed")
        self.assertTrue(ledger.verify(st)[0])
        eng.authorized = ["192.0.2.0/24"]
        with self.assertRaises(EngagementError):
            v.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_fixed.xml"))

    def test_command_template_is_safe(self):
        from rfbench import verify as v
        st, *_ = lab_store()
        f = st.findings()[0]
        with self.assertRaises(v.VerifyError):
            v.build_command(f, 80, "x; rm -rf /")
        self.assertEqual(v.build_command(f, 80, "smb-vuln-ms17-010")[:4], ["nmap", "-Pn", "-p", "80"])

    def test_inconclusive_leaves_status(self):
        from rfbench import verify as v
        st, eng, cfg, _ = lab_store()
        fid = next(f.id for f in st.findings() if f.tag == "db_blank_password")
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as t:
            t.write('<nmaprun><host><status state="down"/><address addr="10.10.3.10" addrtype="ipv4"/></host></nmaprun>')
        r = v.verify(st, eng, cfg, fid, result_xml=t.name)
        os.unlink(t.name)
        self.assertEqual(r["outcome"], "inconclusive")
        self.assertEqual(st.get_finding(fid).status, "detected")


class TestBenchmarkAnswerKeys(unittest.TestCase):
    def test_exact_solver_matches_hand_written_keys(self):
        cfg = Config.load()
        for d in sorted(SCEN.iterdir()):
            st, eng, key = load_scenario(d, cfg)
            an = Analysis(st, eng, cfg)
            size, sets = min_fix_sets(an.model, an.fixes)
            got = sorted(sorted(f.id for f in s) for s in sets if len(s) == size)
            self.assertEqual(size, key["min_fixes"], d.name)
            self.assertEqual(got, sorted(sorted(s) for s in key["optimal_sets"]), d.name)

    def test_min_effort_cut_really_cuts(self):
        cfg = Config.load()
        st, eng, _ = load_scenario(SCEN / "s1_chokepoint", cfg)
        an = Analysis(st, eng, cfg)
        cut, eff, _ = min_effort_cut(an.model, an.fixes)
        m, b = combine(list(cut))
        self.assertFalse(jewels_reachable_worst_case(an.model, m, b))
        self.assertAlmostEqual(eff, sum(f.effort for f in cut))
        # no strictly cheaper single/double fix leaves the jewel safe
        import itertools
        for k in (1, 2):
            for combo in itertools.combinations(an.fixes, k):
                if sum(f.effort for f in combo) < eff - 1e-9:
                    mm, bb = combine(list(combo))
                    self.assertTrue(jewels_reachable_worst_case(an.model, mm, bb))


class TestExports(unittest.TestCase):
    def test_report_navigator_json(self):
        from rfbench import report
        st, eng, cfg, _ = lab_store()
        an = Analysis(st, eng, cfg, runs=600, seed=1)
        base, steps = plan(an.sim, an.fixes, max_steps=3)
        cut, eff, _ = min_effort_cut(an.model, an.fixes)
        with tempfile.TemporaryDirectory() as d:
            p = report.build_html(an, steps, base, cut, eff, os.path.join(d, "r.html"))
            with open(p, encoding="utf-8") as fh:
                txt = fh.read()
            self.assertIn("<svg", txt)
            self.assertIn("evidence ledger", txt)
            import xml.etree.ElementTree as ET
            svg = txt[txt.index("<svg"):txt.index("</svg>") + 6]
            ET.fromstring(svg)  # well-formed
        nav = report.navigator_layer(an)
        self.assertIn("T1210", {t["techniqueID"] for t in nav["techniques"]})
        js = report.json_export(an, steps, base, cut, eff)
        json.dumps(js)
        self.assertTrue(js["ledger_ok"])

    def test_html_escapes_untrusted_text(self):
        from rfbench import report
        st, eng, cfg, _ = lab_store()
        f = st.findings()[0]
        f.title = "<script>alert(1)</script>"
        st.put_finding(f)
        an = Analysis(st, eng, cfg, runs=300, seed=1)
        base, steps = plan(an.sim, an.fixes, max_steps=1)
        with tempfile.TemporaryDirectory() as d:
            path = report.build_html(an, steps, base, (), 0.0, os.path.join(d, "r.html"))
            with open(path, encoding="utf-8") as fh:
                txt = fh.read()
        self.assertNotIn("<script>alert(1)</script>", txt)


class TestCLI(unittest.TestCase):
    def test_demo_and_commands(self):
        from rfbench.cli import main
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            eng = str(LAB / "engagement.yaml")
            self.assertEqual(main(["demo", "--runs", "500", "-o", os.path.join(d, "o.html")]), 0)
            self.assertEqual(main(["ingest", "--db", db, "-e", eng, "--nmap", str(LAB / "nmap.xml"), "--nessus", str(LAB / "nessus.nessus")]), 0)
            for cmd in (["findings"], ["simulate"], ["paths"], ["plan"], ["fixes"], ["ledger"]):
                self.assertEqual(main(cmd + ["--db", db, "-e", eng, "--runs", "400"]), 0, cmd)
            self.assertEqual(main(["whatif", "--db", db, "-e", eng, "--runs", "400", "--fix", "net:F3"]), 0)
            self.assertEqual(main(["whatif", "--db", db, "-e", eng, "--runs", "400", "--fix", "nope"]), 2)
            self.assertEqual(main(["ingest", "--db", db, "-e", os.path.join(d, "missing.yaml"), "--nmap", str(LAB / "nmap.xml")]), 2)

    def test_intel_import(self):
        from rfbench.cli import main
        from rfbench import intel
        with tempfile.TemporaryDirectory() as d:
            def w(name, text):
                path = os.path.join(d, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                return path
            epss = w("epss.csv", "#model_version:v2025,score_date:2026-01-01\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n")
            kev = w("kev.csv", "cveID,vendorProject\nCVE-2024-0001,X\n")
            msf = w("msf.txt", "exploit/x CVE-2024-0001 and CVE-2024-0002\n")
            out = os.path.join(d, "intel.csv")
            self.assertEqual(main(["intel", "import", "--epss", epss, "--kev", kev, "--msf", msf, "-o", out]), 0)
            t = intel.load(out).table
            self.assertEqual(t["CVE-2024-0001"], {"cvss": None, "epss": 0.5, "kev": 1, "msf": 1})
            self.assertEqual(t["CVE-2024-0002"]["msf"], 1)


if __name__ == "__main__":
    unittest.main()

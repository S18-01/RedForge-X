import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from helpers import LAB, ROOT, lab_store
from rfbench import exporters, ledger, snapshot, verify
from rfbench.analysis import Analysis
from rfbench.config import Config
from rfbench.db import Store
from rfbench.engagement import Engagement
from rfbench.fixes import whatif
from rfbench.ingest import ingest
from rfbench.intel import Intel


def full_store(cfg=None):
    cfg = cfg or Config.load()
    eng = Engagement.load(LAB / "engagement.yaml")
    st = Store()
    ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus"), ("burp", LAB / "burp.xml"), ("pcap", LAB / "capture.pcap")], eng, cfg)
    return st, eng, cfg


class TestSnapshots(unittest.TestCase):
    def test_diff_reports_closed_regressed_and_confidence(self):
        st, eng, cfg = full_store()
        an = Analysis(st, eng, cfg, runs=500, seed=1)
        a_id, a = snapshot.take(st, an, "before", ts="2026-01-01T00:00:00+00:00")
        fid = next(f.id for f in st.findings() if f.tag == "db_blank_password")
        verify.claim_fix(st, fid)
        verify.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_fixed.xml"))
        an2 = Analysis(st, eng, cfg, runs=500, seed=1)
        b_id, b = snapshot.take(st, an2, "after", ts="2026-01-02T00:00:00+00:00")
        d = snapshot.diff(st.get_snapshot(a_id), st.get_snapshot(b_id))
        self.assertEqual(d["closed"], [fid])
        self.assertLess(d["loss"][1], d["loss"][0])
        self.assertEqual(d["new"] + d["gone"] + d["regressed"], [])
        verify.verify(st, eng, cfg, fid, result_xml=str(LAB / "recheck_db01_still_vulnerable.xml"))
        c_id, _ = snapshot.take(st, Analysis(st, eng, cfg, runs=500, seed=1), "regress", ts="2026-01-03T00:00:00+00:00")
        self.assertEqual(snapshot.diff(st.get_snapshot(b_id), st.get_snapshot(c_id))["regressed"], [fid])
        self.assertTrue(ledger.verify(st)[0])
        self.assertEqual(len(st.snapshots()), 3)

    def test_new_and_gone_findings(self):
        a = {"findings": {"x": {"status": "detected", "confidence": .5}, "y": {"status": "detected", "confidence": .5}}, "loss": 1, "jewels": {}}
        b = {"findings": {"y": {"status": "detected", "confidence": .9}, "z": {"status": "detected", "confidence": .5}}, "loss": 2, "jewels": {}}
        d = snapshot.diff(a, b)
        self.assertEqual((d["new"], d["gone"]), (["z"], ["x"]))
        self.assertEqual(d["confidence"], [("y", .5, .9)])


class TestRiskClock(unittest.TestCase):
    def test_intel_change_moves_risk_with_same_seed(self):
        st, eng, cfg = full_store()
        an = Analysis(st, eng, cfg, runs=800, seed=9)
        sid, _ = snapshot.take(st, an, "baseline")
        snap = st.get_snapshot(sid)
        # no change in intel -> exactly no change in risk (same findings, same seed)
        same = snapshot.clock(st, eng, cfg, snap)
        self.assertEqual(same["loss_old"], same["loss_new"])
        self.assertEqual(same["cve_changes"], [])
        # EternalBlue loses its KEV/Metasploit/EPSS signal -> risk falls, and the report names the CVE
        table = {k: dict(v) for k, v in cfg.intel.table.items()}
        table["CVE-2017-0144"] = {"cvss": 8.1, "epss": 0.02, "kev": 0, "msf": 0}
        table["CVE-2017-0143"] = {"cvss": 8.1, "epss": 0.02, "kev": 0, "msf": 0}
        cfg2 = dataclasses.replace(cfg, intel=Intel(table))
        r = snapshot.clock(st, eng, cfg2, snap)
        self.assertLess(r["loss_new"], r["loss_old"])
        cves = {c["cve"]: c["notes"] for c in r["cve_changes"]}
        self.assertIn("CVE-2017-0144", cves)
        self.assertTrue(any("KEV" in n for n in cves["CVE-2017-0144"]))
        self.assertTrue(r["step_moves"] and all(m["p_new"] < m["p_old"] for m in r["step_moves"] if "MS17-010" in m["step"]))

    def test_new_kev_listing_raises_risk(self):
        st, eng, cfg = full_store()
        table = {k: dict(v) for k, v in cfg.intel.table.items()}
        table["CVE-2011-2523"]["kev"] = 0
        table["CVE-2011-2523"]["msf"] = 0
        old = dataclasses.replace(cfg, intel=Intel(table))
        sid, _ = snapshot.take(st, Analysis(st, eng, old, runs=800, seed=4), "old intel")
        r = snapshot.clock(st, eng, cfg, st.get_snapshot(sid))  # cfg has the msf module again
        self.assertGreater(r["loss_new"], r["loss_old"])
        self.assertTrue(any("Metasploit" in n for c in r["cve_changes"] for n in c["notes"]))


class TestExporters(unittest.TestCase):
    def setUp(self):
        self.st, self.eng, self.cfg = full_store()
        self.an = Analysis(self.st, self.eng, self.cfg, runs=200)

    def test_defectdojo(self):
        d = exporters.defectdojo(self.an)
        json.dumps(d)
        fs = d["findings"]
        self.assertTrue(fs)
        self.assertTrue(all(f["title"] and f["severity"] in ("Critical", "High", "Medium", "Low") and f["unique_id_from_tool"] for f in fs))
        ms17 = next(f for f in fs if f["cve"] == "CVE-2017-0143" or f["cve"] == "CVE-2017-0144")
        self.assertTrue(ms17["active"])
        fid = next(f.id for f in self.st.findings() if f.tag == "db_blank_password")
        self.st.set_status(fid, "verified_closed")
        closed = next(f for f in exporters.defectdojo(self.an)["findings"] if f["unique_id_from_tool"] == fid)
        self.assertFalse(closed["active"])
        self.assertFalse(any(f["vuln_id_from_tool"] == "untagged" for f in fs))

    def test_vex_structure_and_states(self):
        fid = next(f.id for f in self.st.findings() if f.tag == "db_blank_password")
        self.st.set_status(fid, "verified_closed")
        v = exporters.cyclonedx_vex(self.an)
        json.dumps(v)
        self.assertEqual((v["bomFormat"], v["specVersion"]), ("CycloneDX", "1.5"))
        refs = {c["bom-ref"] for c in v["components"]}
        self.assertEqual(len(refs), len(v["components"]))
        for vul in v["vulnerabilities"]:
            self.assertIn(vul["analysis"]["state"], {"resolved", "in_triage", "exploitable"})
            self.assertTrue(all(a["ref"] in refs for a in vul["affects"]))
        closed = [x for x in v["vulnerabilities"] if x["id"] == f"REDFORGE-{fid}"]
        self.assertEqual(closed[0]["analysis"]["state"], "resolved")
        self.assertTrue(any(x["id"].startswith("CVE-") for x in v["vulnerabilities"]))


class ServerFixture(unittest.TestCase):
    def setUp(self):
        from rfbench.server import make_server
        st, eng, cfg = full_store()
        self.an = Analysis(st, eng, cfg, runs=500, seed=2)
        self.srv = make_server(self.an, port=0)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path):
        with urllib.request.urlopen(self.base + path) as r:
            return r.status, dict(r.headers), r.read()


class TestWhatIfApi(ServerFixture):
    def test_whatif_matches_engine_and_is_validated(self):
        _, _, body = self.get("/api/fixes")
        fixes = json.loads(body)
        self.assertEqual(len(fixes), len(self.an.fixes))
        ids = [fixes[0]["id"], fixes[1]["id"]]
        _, _, body = self.get("/api/whatif?fix=" + ",".join(ids))
        r = json.loads(body)
        before, after, sel = whatif(self.an.sim, self.an.fixes, ids)
        self.assertAlmostEqual(r["after"], after.loss_mean, places=6)
        self.assertAlmostEqual(r["before"], before.loss_mean, places=6)
        self.assertAlmostEqual(r["effort_h"], sum(f.effort for f in sel))
        for bad in ("/api/whatif", "/api/whatif?fix=nope", "/api/whatif?fix=" + ",".join(["net:F2"] * 61)):
            with self.assertRaises(urllib.error.HTTPError) as e:
                self.get(bad)
            self.assertEqual(e.exception.code, 400)

    def test_app_assets_and_csp(self):
        st, h, body = self.get("/app")
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        self.assertNotIn(b"<script>", body.replace(b'<script src="/app.js">', b""))  # no inline script
        st, h, js = self.get("/app.js")
        self.assertIn("javascript", h["Content-Type"])
        self.assertNotIn(b"innerHTML", js)
        self.assertNotIn(b"eval(", js)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_dashboard_script_runs_against_live_server(self):
        _, _, js = self.get("/app.js")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "app.js")
            with open(p, "wb") as fh:
                fh.write(js)
            r = subprocess.run(["node", str(ROOT / "tests" / "rfbench" / "dom_stub.js"), self.base, p], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(out["err"], "")
        self.assertEqual(out["errEnd"], "")
        self.assertGreater(out["fixRows"], 5)
        self.assertGreater(out["checkRows"], 0)
        self.assertGreater(out["jewelRows"], 3)
        num = lambda s: float(s.replace(",", ""))
        self.assertLess(num(out["after"]), num(out["before"]))      # applying the quick-win plan lowers the loss
        self.assertTrue(out["firstChecked"] or num(out["effort"].split()[0]) > 0)
        self.assertEqual(out["afterClear"], out["before"])           # clearing returns to baseline
        self.assertTrue(out["barWidth"].endswith("%"))


class TestCLINext(unittest.TestCase):
    def test_snapshot_clock_export(self):
        from rfbench.cli import main
        eng = str(LAB / "engagement.yaml")
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            base = ["--db", db, "-e", eng, "--runs", "300"]
            self.assertEqual(main(["ingest", "--db", db, "-e", eng, "--nmap", str(LAB / "nmap.xml"), "--nessus", str(LAB / "nessus.nessus")]), 0)
            self.assertEqual(main(["snapshot", "diff"] + base), 2)                      # nothing to diff yet
            self.assertEqual(main(["clock"] + base), 2)                                 # no snapshot yet
            self.assertEqual(main(["snapshot", "save", "--label", "one"] + base), 0)
            self.assertEqual(main(["clock"] + base), 0)
            fid = Store(db).findings()[0].id
            main(["claim-fix", fid, "--db", db, "-e", eng])
            self.assertEqual(main(["snapshot", "save", "--label", "two"] + base), 0)
            self.assertEqual(main(["snapshot", "diff"] + base), 0)
            self.assertEqual(main(["snapshot", "list"] + base), 0)
            for what in ("defectdojo", "vex"):
                out = os.path.join(d, what + ".json")
                self.assertEqual(main(["export", what, "-o", out] + base), 0)
                with open(out, encoding="utf-8") as fh:
                    json.load(fh)


class TestWindowsAndSafety(unittest.TestCase):
    def test_scope_check_cidr_semantics(self):
        e = Engagement.from_dict({"authorized": ["10.10.0.0/16"], "excluded": ["10.10.9.0/24"]})
        self.assertTrue(e.target_in_scope("10.10.1.0/24"))
        self.assertTrue(e.target_in_scope("10.10.1.5"))
        self.assertFalse(e.target_in_scope("10.10.0.0/15"))      # only partly authorized
        self.assertFalse(e.target_in_scope("10.10.9.0/24"))      # excluded
        self.assertFalse(e.target_in_scope("10.10.8.0/21"))      # overlaps an exclusion
        self.assertFalse(e.target_in_scope("192.168.1.1"))
        self.assertFalse(e.target_in_scope("not-an-ip"))
        self.assertFalse(Engagement.from_dict({}).target_in_scope("10.0.0.1"))

    def test_scope_check_cli_exit_codes(self):
        from rfbench.cli import main
        eng = str(LAB / "engagement.yaml")
        self.assertEqual(main(["scope-check", "-e", eng, "10.10.1.0/24", "10.10.3.10"]), 0)
        self.assertEqual(main(["scope-check", "-e", eng, "10.10.1.0/24", "8.8.8.8"]), 1)

    def test_intrusive_scripts_blocked_for_live_rechecks(self):
        st, eng, cfg, _ = lab_store()
        fid = next(f.id for f in st.findings() if f.tag == "db_blank_password")   # mysql-empty-password attempts a login
        ran = []
        with self.assertRaises(verify.VerifyError):
            verify.verify(st, eng, cfg, fid, runner=lambda c: ran.append(c) or "")
        self.assertEqual(ran, [], "nothing may be executed when the script is intrusive and not allowed")
        self.assertTrue(any(e["kind"] == "verify_blocked" for e in ledger.entries(st)))
        xml = open(LAB / "recheck_db01_fixed.xml", encoding="utf-8").read()
        r = verify.verify(st, eng, cfg, fid, runner=lambda c: xml, allow_intrusive=True)  # explicit opt-in runs the (stubbed) check
        self.assertEqual(r["status"], "verified_closed")
        # a non-intrusive script needs no flag
        ms17 = next(f.id for f in st.findings() if f.tag == "smbv1_rce" and f.ip == "10.10.2.10")
        ok = '<nmaprun><host><status state="up"/><address addr="10.10.2.10" addrtype="ipv4"/><hostscript><script id="smb-vuln-ms17-010" output="State: NOT VULNERABLE"/></hostscript></host></nmaprun>'
        self.assertEqual(verify.verify(st, eng, cfg, ms17, runner=lambda c: ok)["status"], "verified_closed")


class TestClockWarnsOnIncompleteIntel(unittest.TestCase):
    def test_missing_rows_reported(self):
        st, eng, cfg, _ = lab_store()
        sid, _ = snapshot.take(st, Analysis(st, eng, cfg, runs=300, seed=1), "base")
        partial = Intel({"CVE-2021-41773": dict(cfg.intel.table["CVE-2021-41773"])})   # a feed that only knows one CVE
        r = snapshot.clock(st, eng, dataclasses.replace(cfg, intel=partial), st.get_snapshot(sid))
        self.assertIn("CVE-2017-0144", r["missing_in_new"])
        self.assertGreater(r["msf_dropped"], 0)
        full = snapshot.clock(st, eng, cfg, st.get_snapshot(sid))
        self.assertEqual((full["missing_in_new"], full["msf_dropped"]), ([], 0))


if __name__ == "__main__":
    unittest.main()


class TestCliReleasesDatabase(unittest.TestCase):
    def test_cli_closes_the_stores_it_opened_but_not_the_callers(self):
        import sqlite3
        from rfbench.cli import main
        from rfbench.db import Store
        eng = str(LAB / "engagement.yaml")
        mine = Store()
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            self.assertEqual(main(["ingest", "--db", db, "-e", eng, "--nmap", str(LAB / "nmap.xml")]), 0)
            self.assertEqual(main(["findings", "--db", db]), 0)
            opened = Store(db)  # a store opened outside main stays usable
            opened.conn.execute("select 1")
            opened.close()
            if os.path.isdir("/proc/self/fd"):  # Linux: a lingering file handle is what makes Windows refuse to delete the file
                held = [f for f in os.listdir("/proc/self/fd") if os.path.exists(f"/proc/self/fd/{f}") and db in os.readlink(f"/proc/self/fd/{f}")]
                self.assertEqual(held, [])
            os.remove(db)  # would raise PermissionError on Windows if main() had left the file open
        mine.conn.execute("select 1")  # the caller's store was not closed by main()
        with self.assertRaises(sqlite3.ProgrammingError):
            s = Store()
            s.close()
            s.conn.execute("select 1")

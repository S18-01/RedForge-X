import json
import os
import random
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from helpers import LAB, SCEN, lab_store
from rfbench import _pcapgen as pg
from rfbench import ledger, msf
from rfbench.analysis import Analysis
from rfbench.bench import load_scenario
from rfbench.config import Config
from rfbench.db import Store
from rfbench.engagement import Engagement
from rfbench.fixes import combine, generate_fixes, jewels_reachable_worst_case, min_effort_cut, min_effort_cut_bruteforce
from rfbench.graph import Model
from rfbench.ingest import ingest
from rfbench.models import Finding, Service
from rfbench.sim import Simulation
from rfbench.parsers import burp as burp_parser
from rfbench.parsers import pcap as pcap_parser
from rfbench.voi import next_checks


def write(d, name, text, mode="w"):
    p = os.path.join(d, name)
    with open(p, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        fh.write(text)
    return p


BURP = """<?xml version="1.0"?><issues>
<issue><name>SQL injection</name><host ip="10.10.1.10">https://web01.lab.local:8443</host><path><![CDATA[/a]]></path><severity>High</severity><confidence>Certain</confidence></issue>
<issue><name>OS command injection</name><host ip="10.10.1.10">http://web01.lab.local</host><path>/b</path><severity>High</severity><confidence>Tentative</confidence></issue>
<issue><name>Frameable response</name><host ip="10.10.1.10">http://web01.lab.local</host><path>/</path><severity>Information</severity><confidence>Firm</confidence></issue>
<issue><name>Weird new issue</name><host ip="10.10.1.10">http://web01.lab.local</host><path>/c</path><severity>Low</severity><confidence>Firm</confidence></issue>
<issue><name>SQL injection</name><host>http://nohost</host><path>/z</path><severity>High</severity><confidence>Certain</confidence></issue>
</issues>"""


class TestBurp(unittest.TestCase):
    def test_parse(self):
        cfg = Config.load()
        with tempfile.TemporaryDirectory() as d:
            hosts, services, fs = burp_parser.parse(write(d, "b.xml", BURP), cfg.classifier)
        by = {(f.tag, f.port): f for f in fs}
        self.assertEqual(by[("web_sqli", 8443)].evidence_type, "burp_certain")      # https URL with explicit port
        self.assertEqual(by[("web_cmd_injection", 80)].evidence_type, "burp_tentative")
        self.assertIn(("untagged", 80), by)                                          # unknown issue kept, not modelled
        self.assertEqual(len(fs), 3)                                                 # Information skipped, ipless skipped
        self.assertEqual({s.port for s in services}, {8443, 80})
        self.assertEqual(cfg.classifier.owasp("web_sqli"), "A03:2021 Injection")

    def test_rejects_other_xml(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "x.xml", "<nmaprun/>")
            with self.assertRaises(ValueError):
                burp_parser.parse(p, Config.load().classifier)

    def test_sqli_creates_attack_path_and_priors(self):
        cfg = Config.load()
        eng = Engagement.load(LAB / "engagement.yaml")
        st = Store()
        ingest(st, [("nmap", LAB / "nmap.xml"), ("burp", LAB / "burp.xml")], eng, cfg)
        f = next(x for x in st.findings() if x.tag == "web_sqli")
        self.assertAlmostEqual(f.confidence, 0.90)
        an = Analysis(st, eng, cfg, runs=200)
        self.assertTrue(any(i.rule_id == "R13" for i in an.model.instances))


class TestPcap(unittest.TestCase):
    def setUp(self):
        self.pk = pg.demo_lab_capture()

    def parse_all(self, d):
        out = {}
        for name, fn in (("le.pcap", pg.write_pcap), ("be.pcap", lambda p, k: pg.write_pcap(p, k, big_endian=True)), ("x.pcapng", pg.write_pcapng)):
            p = os.path.join(d, name)
            fn(p, self.pk)
            out[name] = pcap_parser.parse(p)
        return out

    def test_formats_agree_and_detect(self):
        with tempfile.TemporaryDirectory() as d:
            res = self.parse_all(d)
        keys = {n: sorted((f.ip, f.port, f.tag) for f in r[2]) for n, r in res.items()}
        self.assertEqual(keys["le.pcap"], keys["be.pcap"])
        self.assertEqual(keys["le.pcap"], keys["x.pcapng"])
        self.assertEqual(keys["le.pcap"], [("10.10.1.10", 80, "cleartext_creds_observed"), ("10.10.1.10", 443, "weak_tls"),
                                           ("10.10.1.20", 21, "cleartext_creds_observed"), ("10.10.2.10", 445, "smbv1_enabled"),
                                           ("10.10.2.30", 23, "cleartext_creds_observed")])

    def test_credential_values_never_stored(self):
        with tempfile.TemporaryDirectory() as d:
            res = self.parse_all(d)
        blob = json.dumps([[f.__dict__ for f in r[2]] for r in res.values()])
        for secret in ("labpass", "labuser", "bGFidXNlcjpsYWJwYXNz"):
            self.assertNotIn(secret, blob)

    def test_no_false_positives(self):
        c, s = ("10.0.0.5", 40000), ("10.0.0.9", 23)
        pk = [pg.tcp_packet(*s, *c, b"login: "), pg.tcp_packet(*c, *s, b"bob\r\n")]            # never reached the password step
        pk += [pg.tcp_packet("10.0.0.9", 443, "10.0.0.5", 41000, pg.tls_server_hello(0x0303))]  # TLS 1.2 is fine
        pk += [pg.tcp_packet("10.0.0.9", 80, "10.0.0.5", 42000, b"HTTP/1.1 200 OK\r\n\r\n")]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "n.pcap")
            pg.write_pcap(p, pk)
            self.assertEqual(pcap_parser.parse(p)[2], [])

    def test_vlan_tag_and_robustness(self):
        c, s = ("10.0.0.5", 40000), ("10.0.0.9", 21)
        pk = [pg.tcp_packet(*c, *s, b"USER a\r\n", vlan=True), pg.tcp_packet(*c, *s, b"PASS b\r\n", vlan=True)]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.pcap")
            pg.write_pcap(p, pk)
            self.assertEqual([f.tag for f in pcap_parser.parse(p)[2]], ["cleartext_creds_observed"])
            raw = open(p, "rb").read()
            write(d, "t.pcap", raw[:-7], "wb")
            pcap_parser.parse(os.path.join(d, "t.pcap"))  # truncated final packet: no crash
            write(d, "j.bin", b"hello world, not a capture", "wb")
            with self.assertRaises(pcap_parser.PcapError):
                pcap_parser.parse(os.path.join(d, "j.bin"))

    def test_pcap_evidence_feeds_attack_graph(self):
        cfg = Config.load()
        eng = Engagement.load(LAB / "engagement.yaml")
        st = Store()
        ingest(st, [("nmap", LAB / "nmap.xml"), ("pcap", LAB / "capture.pcap")], eng, cfg)
        f = next(x for x in st.findings() if x.tag == "cleartext_creds_observed" and x.ip == "10.10.2.30")
        self.assertEqual(f.evidence_types, ["pcap"])
        an = Analysis(st, eng, cfg, runs=200)
        self.assertTrue(any(i.rule_id == "R12" and i.target == "10.10.2.30" for i in an.model.instances))


class TestMetasploit(unittest.TestCase):
    def test_script_is_check_only_and_scoped(self):
        st, eng, cfg, _ = lab_store()
        text, included, skipped = msf.build_resource_script(st, eng, cfg)
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
        self.assertTrue(included)
        cmds = {ln.split()[0] for ln in lines}
        self.assertTrue(cmds <= {"setg", "use", "set", "run", "check", "exit"}, cmds)
        self.assertFalse(any(ln.split()[0] in ("exploit", "sessions", "shell", "run -j") for ln in lines))
        # `run` only directly after a scanner module; exploit modules must be followed by `check`
        for i, ln in enumerate(lines):
            if ln.startswith("use exploit/"):
                self.assertEqual(lines[i + 3], "check")
            if ln.startswith("use auxiliary/scanner/"):
                self.assertEqual(lines[i + 3], "run")
        eng.authorized = ["10.10.1.0/24"]
        text2, inc2, skip2 = msf.build_resource_script(st, eng, cfg)
        self.assertNotIn("10.10.2.", text2)
        self.assertTrue(any(why == "outside authorized scope" for _, why in skip2))

    def test_import_positive_context_and_confidence(self):
        st, eng, cfg, _ = lab_store()
        before = {f.id: f.confidence for f in st.findings()}
        r = msf.import_check_output(st, eng, cfg, LAB / "msf_check_output.txt")
        self.assertEqual((r["positive"], r["negative"]), (2, 0))
        smb = next(f for f in st.findings() if f.ip == "10.10.2.20" and f.tag == "smbv1_rce")
        apache = next(f for f in st.findings() if f.ip == "10.10.1.10" and f.tag == "web_rce_apache" and f.port == 80)
        self.assertGreater(smb.confidence, before[smb.id])
        self.assertIn("safe_check", smb.evidence_types)
        self.assertIn("safe_check", apache.evidence_types)  # tag came from the preceding `use` line
        self.assertTrue(ledger.verify(st)[0])

    def test_negative_closes_only_claimed_fixes_and_scope(self):
        st, eng, cfg, _ = lab_store()
        fs = {f.ip: f for f in st.findings() if f.tag == "smbv1_rce"}
        st.set_status(fs["10.10.2.20"].id, "fix_claimed")
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "m.txt", "[*] use auxiliary/scanner/smb/smb_ms17_010\n"
                                  "[-] 10.10.2.20:445 - Host does not appear to be vulnerable\n"
                                  "[-] 10.10.2.10:445 - Host does not appear to be vulnerable\n"
                                  "[+] 192.168.99.9:445 - Host is likely VULNERABLE to MS17-010!\n")
            r = msf.import_check_output(st, eng, cfg, p)
        self.assertEqual(r["closed"], 1)
        self.assertEqual(r["out_of_scope"], 1)
        self.assertEqual(st.get_finding(fs["10.10.2.20"].id).status, "verified_closed")
        self.assertEqual(st.get_finding(fs["10.10.2.10"].id).status, "detected")  # negative on an unclaimed finding changes nothing


class TestValueOfInformation(unittest.TestCase):
    def test_ranking_and_formula(self):
        st, eng, cfg, _ = lab_store()
        an = Analysis(st, eng, cfg, runs=1500, seed=5)
        base, rows = next_checks(an, top=50)
        self.assertTrue(rows)
        self.assertEqual([r.score for r in rows], sorted((r.score for r in rows), reverse=True))
        for r in rows:
            self.assertLess(r.confidence, 0.995)
            self.assertAlmostEqual(r.shift, 2 * r.confidence * (1 - r.confidence) * abs(r.loss_if_real - r.loss_if_false), places=6)
            self.assertLessEqual(r.loss_if_false, base + 1e-6)
        # total-expectation identity: base = c*L_real + (1-c)*L_false
        r = rows[0]
        self.assertAlmostEqual(base, r.confidence * r.loss_if_real + (1 - r.confidence) * r.loss_if_false, places=4)

    def test_certain_findings_excluded(self):
        st, eng, cfg, _ = lab_store()
        for f in st.findings():
            f.confidence = 0.999
            st.put_finding(f)
        an = Analysis(st, eng, cfg, runs=300)
        self.assertEqual(next_checks(an)[1], [])


def random_model(rng, cfg):
    zones = ["internet", "z1", "z2", "z3"]
    ports = [80, 445, 3306, 22]
    pairs = [("internet", "z1"), ("z1", "z2"), ("z2", "z3"), ("internet", "z2"), ("z1", "z3")]
    flows = []
    for n, (a, b) in enumerate(pairs):
        if rng.random() < 0.7:
            flows.append({"id": f"F{n}", "from": a, "to": b, "ports": rng.sample(ports, rng.randint(1, 3)),
                          "fix_effort": rng.choice([None, 1, 2, 4, 6])})
    hosts = [f"10.0.{z}.{h}" for z in (1, 2, 3) for h in (1, 2)]
    menu = [("web_rce_apache", 80, ["CVE-2021-41773"]), ("smbv1_rce", 445, ["CVE-2017-0144"]), ("db_blank_password", 3306, []),
            ("local_privesc", None, ["CVE-2016-5195"]), ("ssh_weak_password", 22, [])]
    findings, services = [], []
    for ip in hosts:
        for tag, port, cves in rng.sample(menu, rng.randint(0, 3)):
            fid = f"{ip}-{tag}"
            findings.append(Finding(fid, ip, port, tag, tag, cves, 7.0, [{"source": "x", "type": "safe_check", "detail": ""}], 1.0,
                                    product="p", version="1"))
            if port:
                services.append(Service(ip, port))
    jewel = rng.choice([h for h in hosts if h.startswith("10.0.3.")])
    domains = {"d": rng.sample(hosts, 3)} if rng.random() < 0.5 else {}
    eng = Engagement.from_dict({
        "authorized": ["10.0.0.0/8"],
        "zones": {"internet": [], "z1": ["10.0.1.0/24"], "z2": ["10.0.2.0/24"], "z3": ["10.0.3.0/24"]},
        "flows": flows, "credential_domains": domains,
        "crown_jewels": [{"host": jewel, "min_level": "user", "value": 100}],
        "personas": {"targeted": 1.0, "insider": 1.0}, "vantage": {"insider": "z1"},
    })
    for h in domains.get("d", []):
        services.append(Service(h, 22))
    return Model(eng, findings, services, cfg.rules, cfg.personas, cfg)


class TestExactCutSolver(unittest.TestCase):
    def test_matches_bruteforce_on_random_networks(self):
        cfg = Config.load()
        rng = random.Random(2026)
        nontrivial = 0
        for case in range(40):
            m = random_model(rng, cfg)
            fixes = generate_fixes(m, cfg.fixes)
            if len(fixes) > 14:
                fixes = fixes[:14]
            cut, eff, note = min_effort_cut(m, fixes)
            bcut, beff, _ = min_effort_cut_bruteforce(m, fixes, max_size=6)
            if cut is None:
                self.assertIsNone(bcut, f"case {case}: solver gave up but brute force found a cut ({note})")
                continue
            mm, bb = combine(list(cut))
            self.assertFalse(jewels_reachable_worst_case(m, mm, bb), f"case {case}: returned set is not a valid cut")
            if bcut is not None:
                self.assertAlmostEqual(eff, beff, places=9, msg=f"case {case}: not optimal")
            if cut:
                nontrivial += 1
        self.assertGreaterEqual(nontrivial, 10)

    def test_scenarios_known_optima(self):
        cfg = Config.load()
        want = {"s1_chokepoint": 5.5, "s2_flat_same_version": 1.0, "s3_credential_bridge": 3.0}
        for name, eff in want.items():
            st, eng, _ = load_scenario(SCEN / name, cfg)
            an = Analysis(st, eng, cfg)
            cut, got, _ = min_effort_cut(an.model, an.fixes)
            self.assertAlmostEqual(got, eff, places=9, msg=name)

    def test_full_demo_lab_with_all_sources_is_solved(self):
        cfg = Config.load()
        eng = Engagement.load(LAB / "engagement.yaml")
        st = Store()
        ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus"), ("burp", LAB / "burp.xml"), ("pcap", LAB / "capture.pcap")], eng, cfg)
        an = Analysis(st, eng, cfg, runs=200)
        cut, eff, note = min_effort_cut(an.model, an.fixes)
        self.assertIsNotNone(cut, note)
        m, b = combine(list(cut))
        self.assertFalse(jewels_reachable_worst_case(an.model, m, b))


class TestServer(unittest.TestCase):
    def test_api(self):
        from rfbench.server import make_server
        st, eng, cfg, _ = lab_store()
        an = Analysis(st, eng, cfg, runs=400, seed=2)
        srv = make_server(an, port=0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            for path in ("/api/summary", "/api/findings", "/api/plan", "/api/next-checks", "/healthz"):
                with urllib.request.urlopen(base + path) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
                    self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
                    json.loads(r.read())
            with urllib.request.urlopen(base + "/") as r:
                self.assertIn(b"<svg", r.read())
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(base + "/nope")
            self.assertEqual(e.exception.code, 404)
            req = urllib.request.Request(base + "/api/plan", data=b"x", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req)
            self.assertEqual(e.exception.code, 405)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_refuses_remote_bind(self):
        from rfbench.server import make_server
        st, eng, cfg, _ = lab_store()
        with self.assertRaises(ValueError):
            make_server(Analysis(st, eng, cfg, runs=100), host="0.0.0.0", port=0)


class TestCLIExtensions(unittest.TestCase):
    def test_new_commands(self):
        from rfbench.cli import main
        eng = str(LAB / "engagement.yaml")
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            self.assertEqual(main(["ingest", "--db", db, "-e", eng, "--nmap", str(LAB / "nmap.xml"), "--nessus", str(LAB / "nessus.nessus"),
                                   "--burp", str(LAB / "burp.xml"), "--pcap", str(LAB / "capture.pcap")]), 0)
            rc = os.path.join(d, "c.rc")
            self.assertEqual(main(["msf-plan", "--db", db, "-e", eng, "-o", rc]), 0)
            with open(rc, encoding="utf-8") as fh:
                self.assertIn("check", fh.read())
            self.assertEqual(main(["msf-import", "--db", db, "-e", eng, str(LAB / "msf_check_output.txt")]), 0)
            self.assertEqual(main(["next-checks", "--db", db, "-e", eng, "--runs", "400"]), 0)
            self.assertEqual(main(["plan", "--db", db, "-e", eng, "--runs", "400"]), 0)
            self.assertEqual(main(["ingest", "--db", db, "-e", eng, "--pcap", rc]), 2)  # not a capture: clean error, no traceback
            self.assertEqual(main(["serve", "--db", db, "-e", eng, "--host", "0.0.0.0", "--runs", "100"]), 2)


class TestIncrementalGainIsExact(unittest.TestCase):
    """The optimization behind `plan` and `next-checks` must equal full re-evaluation, not merely approximate it."""

    def check(self, an):
        sim, fixes = an.sim, an.fixes
        for pre in ([], fixes[:2], fixes[:5]):
            m0, b0 = combine(pre)
            sim.prepare(m0, b0)
            base = sim.evaluate(m0, b0).loss_mean
            for f in fixes:
                m1, b1 = combine(list(pre) + [f])
                full = base - sim.evaluate(m1, b1).loss_mean
                self.assertAlmostEqual(sim.gain(f.mask, f.flows), full, places=9, msg=f"{f.id} after {[p.id for p in pre]}")

    def test_demo_lab_all_sources(self):
        cfg = Config.load()
        eng = Engagement.load(LAB / "engagement.yaml")
        st = Store()
        ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus"), ("burp", LAB / "burp.xml"), ("pcap", LAB / "capture.pcap")], eng, cfg)
        self.check(Analysis(st, eng, cfg, runs=600, seed=3))

    def test_benchmark_scenarios(self):
        cfg = Config.load()
        for d in sorted(SCEN.iterdir()):
            st, eng, _ = load_scenario(d, cfg)
            self.check(Analysis(st, eng, cfg, runs=500, seed=4, rho=0.7))

    def test_random_networks(self):
        cfg = Config.load()
        rng = random.Random(77)
        for _ in range(8):
            m = random_model(rng, cfg)
            sim = Simulation(m, 300, 5, 0.7)
            fixes = generate_fixes(m, cfg.fixes)
            sim.prepare(frozenset(), frozenset())
            base = sim.evaluate().loss_mean
            for f in fixes:
                self.assertAlmostEqual(sim.gain(f.mask, f.flows), base - sim.evaluate(f.mask, f.flows).loss_mean, places=9)


if __name__ == "__main__":
    unittest.main()

import unittest

from helpers import ROOT  # noqa: F401
from rfbench import alerts, dbadapter, startup
from rfbench.config import Config

CFG = Config.load()


def row(i=1, **kw):
    base = dict(finding_id=f"x{i}", host_address="203.0.113.10", port=80, protocol="tcp", plugin_id="NUCLEI:x",
                title="Apache path traversal", severity="high", cvss_score=7.5, cves=["CVE-2021-41773"],
                description="", solution="", evidence="")
    base.update(kw)
    return base


class EngineCache(unittest.TestCase):
    def setUp(self):
        self.calls = 0
        self.real = startup.build_fixes

        def counting(*a, **k):
            self.calls += 1
            return self.real(*a, **k)
        startup.build_fixes = counting
        dbadapter._ENGINE_CACHE.update(key=None, cfg=None, value=None)

    def tearDown(self):
        startup.build_fixes = self.real

    def test_plan_and_alerts_share_one_engine_run(self):
        rows = [row()]
        dbadapter.plan_from_rows(rows, CFG, top=3)
        dbadapter.plan_from_rows(rows, CFG, top=20)
        alerts.compute_alerts(rows, CFG)
        self.assertEqual(self.calls, 1)

    def test_changed_rows_recompute(self):
        dbadapter.plan_from_rows([row()], CFG)
        dbadapter.plan_from_rows([row(), row(2, title="Other", cves=["CVE-2099-1"])], CFG)
        self.assertEqual(self.calls, 2)

    def test_cached_plan_matches_fresh_plan(self):
        rows = [row()]
        a = dbadapter.plan_from_rows(rows, CFG, top=5)
        b = dbadapter.plan_from_rows(rows, CFG, top=5)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()

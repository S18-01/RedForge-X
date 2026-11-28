"""Scenario loading, calibration against lab trials, and sensitivity analysis."""
from __future__ import annotations

import csv
import itertools
from pathlib import Path

import yaml

from . import fixes as fx
from .analysis import Analysis
from .db import Store
from .engagement import Engagement
from .ingest import ingest
from .sim import Simulation


# ---- scenarios ------------------------------------------------------------------------------
def load_scenario(path, cfg):
    path = Path(path)
    eng = Engagement.load(path / "engagement.yaml")
    st = Store()
    ingest(st, [("nmap", path / "nmap.xml"), ("nessus", path / "nessus.nessus")], eng, cfg)
    key = None
    if (path / "answer_key.yaml").exists():
        key = yaml.safe_load((path / "answer_key.yaml").read_text(encoding="utf-8"))
    return st, eng, key


# ---- calibration -----------------------------------------------------------------------------
def calibration_template(an, path):
    """One row per (rule, target, persona) for you to fill in `success` (0/1) from real lab trials."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "host", "persona", "predicted_p", "success"])
        for p in an.model.personas:
            for i in an.model.instances:
                pr = an.model.instance_p(i, p)
                if pr > 0 and i.type in ("exploit", "credential"):
                    w.writerow([i.rule_id, i.target, p.name, f"{pr:.3f}", ""])


def calibrate(an, trials_csv, bins=4):
    """Compare predicted edge probabilities with observed lab outcomes (rows with an empty success are skipped)."""
    pairs = []
    pmap = {}
    for per in an.model.personas:
        for i in an.model.instances:
            pmap.setdefault((i.rule_id, i.target, per.name), []).append(an.model.instance_p(i, per))
    with open(trials_csv, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            if r.get("success", "").strip() == "":
                continue
            ps = pmap.get((r["rule_id"], r["host"], r["persona"]))
            pred = max(ps) if ps else float(r["predicted_p"])
            pairs.append((pred, int(r["success"])))
    n = len(pairs)
    if n == 0:
        return {"n": 0}
    brier = sum((p - y) ** 2 for p, y in pairs) / n
    base_rate = sum(y for _, y in pairs) / n
    brier_ref = sum((base_rate - y) ** 2 for _, y in pairs) / n
    pairs.sort()
    size = max(1, n // bins)
    table = []
    for k in range(0, n, size):
        chunk = pairs[k:k + size]
        table.append({"n": len(chunk), "mean_pred": sum(p for p, _ in chunk) / len(chunk), "observed": sum(y for _, y in chunk) / len(chunk)})
    return {"n": n, "brier": brier, "brier_climatology": brier_ref, "bins": table, "small_sample": n < 30}


# ---- sensitivity -----------------------------------------------------------------------------
def sensitivity(store, eng, cfg, runs=2000, seed=1337, steps=3):
    variants = [("baseline", dict(p_scale=1.0, rho=None)), ("all p x0.8", dict(p_scale=0.8, rho=None)),
                ("all p x1.2", dict(p_scale=1.2, rho=None)), ("rho = 0", dict(p_scale=1.0, rho=0.0)),
                ("rho = 1", dict(p_scale=1.0, rho=1.0))]
    rows = []
    for name, kw in variants:
        an = Analysis(store, eng, cfg, runs=runs, seed=seed, **kw)
        _, st = fx.plan(an.sim, an.fixes, max_steps=steps)
        rows.append((name, [s.fix.id for s in st]))
    base_first = rows[0][1][0] if rows[0][1] else None
    stable = all((r[1][0] if r[1] else None) == base_first for r in rows)
    return rows, stable

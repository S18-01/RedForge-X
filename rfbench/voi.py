"""Value-of-information planner: which check should you run next?

For a finding with existence probability c, the simulation's expected loss is
    L = c * L_real + (1 - c) * L_false        (law of total expectation; existence is sampled independently)
where L_false is the loss with the finding removed (we already can compute that: it is a fix mask).
Learning whether the finding is real moves the estimate to L_real or L_false, so the expected absolute shift is
    2 * c * (1 - c) * |L_real - L_false|.
We rank checks by that shift per hour of check effort. It is a heuristic for where to spend limited validation time,
not a Bayesian-optimal experiment design (it ignores correlation between findings and the downstream fix decision).
"""
from __future__ import annotations

from dataclasses import dataclass

def info_intrusive(clf, tag):
    _, info = clf.nse_for_tag(tag)
    return bool(info and info.get("intrusive"))


COST_H = {"nmap-nse": 0.1, "metasploit-check": 0.25, "manual": 1.0}


@dataclass
class Check:
    finding_id: str
    host: str
    port: object
    tag: str
    confidence: float
    loss_if_real: float
    loss_if_false: float
    shift: float
    method: str
    cost_h: float
    score: float


def next_checks(an, top=10):
    sim, model, clf = an.sim, an.model, an.cfg.classifier
    base = sim.evaluate().loss_mean
    sim.prepare(frozenset(), frozenset())
    rows = []
    for f in an.findings:
        c = f.confidence
        if c >= 0.995 or c <= 0.0:
            continue
        idxs = frozenset(i.idx for i in model.instances if i.finding_id == f.id)
        if not idxs:
            continue
        l_false = base - sim.gain(idxs, frozenset())
        l_real = (base - (1 - c) * l_false) / c
        shift = 2 * c * (1 - c) * abs(l_real - l_false)
        script, _ = clf.nse_for_tag(f.tag)
        if script:
            method = f"nmap --script {script}" + (" (intrusive)" if info_intrusive(clf, f.tag) else "")
            cost = COST_H["nmap-nse"]
        elif clf.msf_check(f.tag):
            method = f"msf {clf.msf_check(f.tag)['module']}"
            cost = COST_H["metasploit-check"]
        else:
            method, cost = "manual validation", COST_H["manual"]
        rows.append(Check(f.id, f.ip, f.port, f.tag, c, l_real, l_false, shift, method, cost, shift / cost))
    rows.sort(key=lambda r: (-r.score, r.finding_id))
    return base, rows[:top]

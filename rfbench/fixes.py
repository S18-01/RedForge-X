"""Candidate fixes, greedy risk-reduction-per-hour planning, what-if, and exact minimum fix sets."""
from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass, field


@dataclass
class Fix:
    id: str
    name: str
    kind: str  # patch | network | creds
    effort: float
    finding_ids: frozenset = frozenset()
    flows: frozenset = frozenset()
    domains: frozenset = frozenset()
    hosts: tuple = ()
    tag: str = ""
    max_cvss: float = 0.0
    max_cvss_x_maturity: float = 0.0
    mask: frozenset = field(default_factory=frozenset)  # instance indices removed


def generate_fixes(model, catalog):
    fixes = []
    by_tag = {}
    for f in model.findings.values():
        by_tag.setdefault(f.tag, []).append(f)
    inst_by_finding = {}
    for i in model.instances:
        if i.finding_id:
            inst_by_finding.setdefault(i.finding_id, []).append(i)

    def stats(fs):
        cv = max([(f.cvss or 0.0) for f in fs] or [0.0])
        mx = 0.0
        for f in fs:
            m, _, _ = model.cfg.intel.maturity(f.cves, model.cfg.settings)
            mx = max(mx, (f.cvss or 0.0) * m)
        return cv, mx

    for tag, cat in sorted(catalog.get("tags", {}).items()):
        fs = by_tag.get(tag, [])
        if not fs:
            continue
        hosts = sorted({f.ip for f in fs})
        if len(hosts) > 1:
            cv, mx = stats(fs)
            fixes.append(Fix(f"patch:{tag}", f"{cat['name']} (all {len(hosts)} hosts)", "patch",
                             cat["setup"] + cat["per_host"] * len(hosts), frozenset(f.id for f in fs), hosts=tuple(hosts),
                             tag=tag, max_cvss=cv, max_cvss_x_maturity=mx))
        for ip in hosts:
            sub = [f for f in fs if f.ip == ip]
            cv, mx = stats(sub)
            fixes.append(Fix(f"patch:{tag}@{ip}", f"{cat['name']} on {ip}", "patch", cat["setup"] + cat["per_host"],
                             frozenset(f.id for f in sub), hosts=(ip,), tag=tag, max_cvss=cv, max_cvss_x_maturity=mx))
    for fl in model.eng.flows:
        eff = fl.effort if fl.effort is not None else None
        if eff is None:
            continue
        fixes.append(Fix(f"net:{fl.id}", f"Restrict flow {fl.id}: {fl.name}", "network", eff, flows=frozenset([fl.id])))
    cd = catalog.get("credential_domain")
    if cd:
        for dname, hosts in model.eng.domains.items():
            if any(i.domain == dname for i in model.instances):
                fixes.append(Fix(f"creds:{dname}", f"{cd['name']} [{dname}]", "creds", cd["setup"] + cd["per_host"] * len(hosts),
                                 domains=frozenset([dname]), hosts=tuple(hosts)))
    for fx in fixes:
        fx.mask = frozenset(i.idx for i in model.instances
                            if (i.finding_id in fx.finding_ids) or (i.domain is not None and i.domain in fx.domains))
    return fixes


def combine(fixes):
    mask, blocked = set(), set()
    for f in fixes:
        mask |= f.mask
        blocked |= f.flows
    return frozenset(mask), frozenset(blocked)


@dataclass
class PlanStep:
    fix: Fix
    loss_after: float
    gain: float
    cum_effort: float


def plan(sim, fixes, max_steps=8, budget=None, min_gain_frac=1e-3):
    """Lazy-greedy (CELF-style) selection by marginal expected-loss reduction per effort hour.
    Heuristic: risk reduction is not guaranteed submodular here, so no optimality claim is made.
    Gains are computed incrementally (exactly equal to full re-evaluation, see sim.PersonaSim.gain)."""
    base = sim.evaluate().loss_mean
    cur = base
    chosen, spent = [], 0.0
    sim.prepare(frozenset(), frozenset())
    heap = []
    for k, fx in enumerate(fixes):
        g = sim.gain(fx.mask, fx.flows)
        heapq.heappush(heap, (-(g / fx.effort), k, 0, g))
    steps = []
    step = 0
    while heap and len(steps) < max_steps:
        neg, k, stamp, g = heapq.heappop(heap)
        fx = fixes[k]
        if stamp != step:
            g = sim.gain(fx.mask, fx.flows)
            heapq.heappush(heap, (-(g / fx.effort), k, step, g))
            continue
        if g <= min_gain_frac * max(base, 1e-12):
            break
        if budget is not None and spent + fx.effort > budget:
            continue
        chosen.append(fx)
        spent += fx.effort
        cur -= g
        steps.append(PlanStep(fx, cur, g, spent))
        step += 1
        m2, b2 = combine(chosen)
        sim.prepare(m2, b2)
    return base, steps


def whatif(sim, fixes, ids):
    by_id = {f.id: f for f in fixes}
    missing = [i for i in ids if i not in by_id]
    if missing:
        raise KeyError(f"unknown fix id(s): {', '.join(missing)}")
    sel = [by_id[i] for i in ids]
    m, b = combine(sel)
    return sim.evaluate(), sim.evaluate(m, b), sel


def jewels_reachable_worst_case(model, mask, blocked):
    reached = set()
    for p in model.personas:
        comp, _ = model.worst_case(p, mask, blocked)
        for j in model.reached_jewels(comp):
            reached.add(j.name)
    return reached


def hosts_compromisable_worst_case(model, mask, blocked):
    n = 0
    for p in model.personas:
        comp, _ = model.worst_case(p, mask, blocked)
        n += len(comp)
    return n


def min_fix_sets(model, fixes, max_size=5):
    """Exact smallest sets of fixes that leave no crown jewel reachable in the worst case.
    Returns (size, [sets sorted by effort]) or (None, []) if none within max_size."""
    if not jewels_reachable_worst_case(model, frozenset(), frozenset()):
        return 0, [()]
    for k in range(1, max_size + 1):
        good = []
        for combo in itertools.combinations(fixes, k):
            m, b = combine(list(combo))
            if not jewels_reachable_worst_case(model, m, b):
                good.append(combo)
        if good:
            good.sort(key=lambda c: (sum(f.effort for f in c), [f.id for f in c]))
            return k, good
    return None, []


def min_effort_cut_bruteforce(model, fixes, max_size=4, max_combos=300000):
    """Exhaustive reference implementation (small inputs only). Used to cross-check `min_effort_cut` in tests."""
    import math

    if not jewels_reachable_worst_case(model, frozenset(), frozenset()):
        return (), 0.0, "no crown jewel is reachable even in the worst case"
    n = len(fixes)
    k_max, total = 0, 0
    for k in range(1, max_size + 1):
        total += math.comb(n, k)
        if total > max_combos:
            break
        k_max = k
    best, best_eff = None, float("inf")
    for k in range(1, k_max + 1):
        for combo in itertools.combinations(fixes, k):
            eff = sum(f.effort for f in combo)
            if eff >= best_eff:
                continue
            m, b = combine(list(combo))
            if not jewels_reachable_worst_case(model, m, b):
                best, best_eff = combo, eff
    if best is None:
        return None, None, f"brute force up to size {k_max}: no complete cut found"
    return best, best_eff, f"brute force over all subsets up to size {k_max}"


def _counterexample(model, mask, blocked):
    """A concrete worst-case attack chain still reaching a crown jewel: (persona, jewel, chain) or None."""
    for p in model.personas:
        comp, chain = model.worst_case(p, mask, blocked, chains=True)
        for j in model.reached_jewels(comp):
            return p, j, chain[j.host]
    return None


def _min_cost_hitting_set(constraints, cost):
    """Exact minimum-cost set hitting every constraint (branch and bound on an unhit constraint)."""
    best = [float("inf"), None]

    def rec(chosen, c, forbidden):
        if c >= best[0]:
            return
        unhit = [k for k in constraints if not (k & chosen)]
        if not unhit:
            best[0], best[1] = c, set(chosen)
            return
        k = min(unhit, key=lambda x: len(x - forbidden))
        opts = sorted(k - forbidden, key=lambda i: (cost[i], i))
        if not opts:
            return
        skipped = set()
        for i in opts:
            rec(chosen | {i}, c + cost[i], forbidden | skipped)
            skipped.add(i)

    rec(frozenset(), 0.0, frozenset())
    return best[1], best[0]


def min_effort_cut(model, fixes, max_rounds=500):
    """Exact minimum-EFFORT set of fixes leaving no crown jewel reachable when every modelled step succeeds.

    Counterexample-guided: solve a minimum-cost hitting set over the attack chains found so far; if the answer still
    leaves a path to a crown jewel, add that chain ("some chosen fix must break it") and repeat. Each constraint is
    necessary for any valid cut and the final answer is verified by full reachability, so the result is optimal.
    Returns (tuple_of_fixes, effort, note), (None, None, reason) if a chain cannot be broken by any single fix.
    """
    if not jewels_reachable_worst_case(model, frozenset(), frozenset()):
        return (), 0.0, "no crown jewel is reachable even in the worst case"
    cost = [f.effort for f in fixes]
    constraints = []
    for rounds in range(1, max_rounds + 1):
        chosen, _ = _min_cost_hitting_set(constraints, cost)
        chosen = chosen or set()
        sel = [fixes[i] for i in sorted(chosen)]
        m, b = combine(sel)
        ce = _counterexample(model, m, b)
        if ce is None:
            return tuple(sel), sum(f.effort for f in sel), f"exact; {rounds} solver round(s), {len(constraints)} attack-chain constraint(s)"
        per, jewel, chain = ce
        blockers = set()
        for idx, f in enumerate(fixes):
            active = [i for i in chain if i not in f.mask]
            comp, _ = model.closure(per.vantage, active, f.flows)
            if comp.get(jewel.host, 0) < jewel.min_level:
                blockers.add(idx)
        if not blockers:
            return None, None, "an attack chain exists that no single candidate fix can break (add a fix for it)"
        constraints.append(frozenset(blockers))
    return None, None, "solver round limit reached"

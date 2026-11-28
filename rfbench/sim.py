"""Seeded Monte Carlo over the attack model with common random numbers.

Each run samples (a) whether every finding is real (confidence), and (b) whether every attack
instance succeeds. With `correlation` rho, an instance reuses a latent draw shared by every
instance with the same corr_key (same rule + product + version, or same credential domain) with
probability rho, so "it worked on one box" makes it likelier on its twins.

Samples are drawn once; applying a fix only *removes* instances/flows from the same samples,
so before/after comparisons use identical randomness (low-variance paired deltas).
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


@dataclass
class Eval:
    runs: int
    hits: dict  # jewel name -> count
    loss_mean: float
    loss_se: float
    host_hits: dict  # ip -> count (any access)

    def p(self, name):
        return wilson(self.hits.get(name, 0), self.runs)


class PersonaSim:
    def __init__(self, model, persona, runs, seed, rho):
        self.model, self.persona, self.runs, self.seed, self.rho = model, persona, runs, seed, rho
        self.succ = self._sample()
        self.base_hit_runs = None
        self.base = self.evaluate(frozenset(), frozenset(), _first=True)

    def _sample(self):
        m, per = self.model, self.persona
        rng = random.Random(f"{self.seed}:{per.name}")
        insts = [(i, m.instance_p(i, per)) for i in m.instances]
        insts = [(i, p) for i, p in insts if p > 0]
        fids = sorted(m.findings)
        conf = {fid: m.findings[fid].confidence for fid in fids}
        keys = sorted({i.corr_key for i, _ in insts}, key=repr)
        rho = self.rho
        out = []
        for _ in range(self.runs):
            exists = {fid: rng.random() < conf[fid] for fid in fids}
            shared = {k: rng.random() for k in keys}
            s = []
            for inst, p in insts:
                coin = rng.random() < rho
                own = rng.random()
                u = shared[inst.corr_key] if coin else own
                if u < p and (inst.finding_id is None or exists[inst.finding_id]):
                    s.append(inst.idx)
            out.append(tuple(s))
        return out

    def evaluate(self, mask, blocked, _first=False, hosts=False):
        m = self.model
        vz = self.persona.vantage
        values = {j.name: j.value for j in m.jewels}
        hits = {j.name: 0 for j in m.jewels}
        host_hits = {}
        s1 = s2 = 0.0
        runs_iter = range(self.runs) if (_first or hosts) else self.base_hit_runs
        hit_runs = []
        for r in runs_iter:
            active = [i for i in self.succ[r] if i not in mask] if mask else self.succ[r]
            comp, _ = m.closure(vz, active, blocked)
            loss = 0.0
            any_hit = False
            for j in m.jewels:
                if comp.get(j.host, 0) >= j.min_level:
                    hits[j.name] += 1
                    loss += j.value
                    any_hit = True
            if any_hit:
                hit_runs.append(r)
            if hosts:
                for h in comp:
                    host_hits[h] = host_hits.get(h, 0) + 1
            s1 += loss
            s2 += loss * loss
        if _first:
            self.base_hit_runs = hit_runs
        n = self.runs
        mean = s1 / n
        var = max(0.0, s2 / n - mean * mean)
        return Eval(n, hits, mean, math.sqrt(var / n), host_hits)

    def prepare(self, mask, blocked):
        """Index which runs depend on which instances/flows under the current fix state (enables exact `gain`)."""
        m = self.model
        self.p_mask, self.p_blocked = frozenset(mask), frozenset(blocked)
        self.p_loss, self.inst_runs, self.pair_runs = {}, {}, {}
        for r in self.base_hit_runs:
            active = [i for i in self.succ[r] if i not in self.p_mask] if self.p_mask else self.succ[r]
            comp, chain, csrc = m.closure_ex(self.persona.vantage, active, self.p_blocked, chains=True)
            loss, used, pairs = 0.0, set(), set()
            for j in m.jewels:
                if comp.get(j.host, 0) >= j.min_level:
                    loss += j.value
                    tz = m.zone.get(j.host, "unknown")
                    for idx, src in zip(chain[j.host], csrc[j.host]):
                        used.add(idx)
                        inst = m.instances[idx]
                        if inst.type in ("exploit", "credential", "reuse"):
                            zs = self.persona.vantage if src == "vantage" else m.zone.get(src, "unknown")
                            zt = m.zone.get(inst.target, "unknown")
                            if zs != zt:
                                pairs.add((zs, zt))
            if loss > 0:
                self.p_loss[r] = loss
                for i in used:
                    self.inst_runs.setdefault(i, []).append(r)
                for pr in pairs:
                    self.pair_runs.setdefault(pr, []).append(r)

    def gain(self, fmask, fflows):
        """Exact expected-loss reduction from additionally applying a fix, relative to the prepared state.
        A run can only change if the fix touches an instance or flow on its attack chain; all other runs are unchanged."""
        m = self.model
        aff = set()
        for i in fmask:
            aff.update(self.inst_runs.get(i, ()))
        for fid in fflows:
            for pr in m.flow_pairs.get(fid, ()):
                aff.update(self.pair_runs.get(pr, ()))
        if not aff:
            return 0.0
        mask, blocked = self.p_mask | fmask, self.p_blocked | fflows
        tot = 0.0
        for r in aff:
            active = [i for i in self.succ[r] if i not in mask]
            comp, _ = m.closure(self.persona.vantage, active, blocked)
            new = 0.0
            for j in m.jewels:
                if comp.get(j.host, 0) >= j.min_level:
                    new += j.value
            tot += self.p_loss[r] - new
        return tot / self.runs

    def top_paths(self, jewel, mask=frozenset(), blocked=frozenset(), top=3):
        m = self.model
        counts = {}
        hits = 0
        for r in self.base_hit_runs:
            active = [i for i in self.succ[r] if i not in mask] if mask else self.succ[r]
            comp, chain = m.closure(self.persona.vantage, active, blocked, chains=True)
            if comp.get(jewel.host, 0) >= jewel.min_level:
                hits += 1
                counts[chain[jewel.host]] = counts.get(chain[jewel.host], 0) + 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
        return [(path, c / max(hits, 1), c / self.runs) for path, c in ranked]


@dataclass
class Combined:
    loss_mean: float
    loss_se: float
    per_persona: dict  # name -> Eval

    def ci(self, z=1.96):
        return max(0.0, self.loss_mean - z * self.loss_se), self.loss_mean + z * self.loss_se


class Simulation:
    def __init__(self, model, runs=5000, seed=1337, rho=0.7):
        self.model, self.runs, self.seed, self.rho = model, runs, seed, rho
        self.sims = [PersonaSim(model, p, runs, seed, rho) for p in model.personas]

    def evaluate(self, mask=frozenset(), blocked=frozenset(), hosts=False):
        per, mean, var = {}, 0.0, 0.0
        for s in self.sims:
            ev = s.evaluate(mask, blocked, hosts=hosts)
            per[s.persona.name] = ev
            w = s.persona.weight
            mean += w * ev.loss_mean
            var += (w * ev.loss_se) ** 2
        return Combined(mean, math.sqrt(var), per)

    def prepare(self, mask=frozenset(), blocked=frozenset()):
        for s in self.sims:
            s.prepare(mask, blocked)

    def gain(self, fmask, fflows):
        """Weighted expected-loss reduction of applying (fmask, fflows) on top of the prepared state."""
        return sum(s.persona.weight * s.gain(frozenset(fmask), frozenset(fflows)) for s in self.sims)

    def host_probs(self, mask=frozenset(), blocked=frozenset()):
        c = self.evaluate(mask, blocked, hosts=True)
        out = {}
        for s in self.sims:
            ev = c.per_persona[s.persona.name]
            for h, n in ev.host_hits.items():
                out[h] = out.get(h, 0.0) + s.persona.weight * n / self.runs
        return out

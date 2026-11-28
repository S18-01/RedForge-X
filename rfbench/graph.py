"""Attack model: rule instances over scanner findings, network flows and credential domains.

An *instance* is one attack step the model considers possible (rule x target [x source]).
Simulation decides which instances succeed; `closure` then computes what an attacker
can reach given those successes and the network topology.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import LEVEL


@dataclass
class Persona:
    name: str
    vantage: str
    skill: float
    needs_public_exploit: bool = False
    nonpublic_factor: float = 1.0
    weight: float = 1.0


@dataclass
class Instance:
    idx: int
    rule_id: str
    rule_name: str
    type: str
    target: str
    ports: tuple
    src: Optional[str]
    finding_id: Optional[str]
    corr_key: tuple
    grants: int
    req_level: int
    min_skill: float
    base_p: float
    uses_maturity: bool
    maturity: float
    public: bool
    domain: Optional[str]
    attack: dict = field(default_factory=dict)

    def label(self):
        who = f"{self.src} -> " if self.src else ""
        return f"{self.rule_id} {who}{self.target}"


class Model:
    def __init__(self, eng, findings, services, rules, personas_cfg, cfg, p_scale=1.0):
        self.eng = eng
        self.cfg = cfg
        self.p_scale = p_scale
        self.findings = {f.id: f for f in findings}
        self.services = services
        self.ports_by_host = {}
        for s in services:
            self.ports_by_host.setdefault(s.ip, set()).add(s.port)
        self.zone = {}
        for ip in {s.ip for s in services} | {f.ip for f in findings} | {j.host for j in eng.jewels}:
            self.zone[ip] = eng.zone_of(ip)
        for hosts in eng.domains.values():
            for ip in hosts:
                self.zone.setdefault(ip, eng.zone_of(ip))
        self.jewels = list(eng.jewels)
        self.flow_table = {}
        self.flow_pairs = {}
        for f in eng.flows:
            self.flow_table.setdefault((f.src, f.dst), []).append(f)
            self.flow_pairs.setdefault(f.id, []).append((f.src, f.dst))
        self.personas = self._personas(personas_cfg)
        self.instances = self._build_instances(rules)

    # ---- personas ------------------------------------------------------
    def _personas(self, pcfg):
        names = list(self.eng.persona_weights) or list(pcfg)
        out = []
        for n in names:
            if n not in pcfg:
                raise ValueError(f"unknown persona {n!r}; known: {sorted(pcfg)}")
            d = pcfg[n]
            w = self.eng.persona_weights.get(n, 1.0)
            out.append(Persona(n, self.eng.vantage.get(n, d["vantage"]), float(d["skill"]),
                               bool(d.get("needs_public_exploit", False)), float(d.get("nonpublic_factor", 1.0)), w))
        total = sum(p.weight for p in out) or 1.0
        for p in out:
            p.weight /= total
        return out

    # ---- instances -----------------------------------------------------
    def _build_instances(self, rules):
        insts = []
        by_tag = {}
        for r in rules:
            if "tag" in r:
                by_tag.setdefault(r["tag"], []).append(r)
        intel, settings = self.cfg.intel, self.cfg.settings

        def add(rule, target, ports, src, f, key, domain=None):
            if f is not None:
                m, public, _ = intel.maturity(f.cves, settings)
            else:
                m, public = 1.0, False
            insts.append(
                Instance(len(insts), rule["id"], rule["name"], rule["type"], target, tuple(ports), src,
                         f.id if f else None, key, LEVEL[rule["grants"]], LEVEL[rule.get("requires_level", "user")],
                         float(rule["min_skill"]), float(rule["base_p"]), bool(rule.get("uses_maturity", False)), m, public,
                         domain, rule.get("attack", {}))
            )

        for f in sorted(self.findings.values(), key=lambda x: x.id):
            for rule in by_tag.get(f.tag, []):
                ports = (f.port,) if f.port is not None else tuple(rule.get("ports", ()))
                key = (rule["id"], f.product or "", f.version or "") if rule["type"] in ("exploit", "credential", "local") else (rule["id"], f.id)
                if rule["type"] in ("exploit", "credential") and not f.product and not f.version:
                    key = (rule["id"], "title", f.title)
                add(rule, f.ip, ports, None, f, key)
        for rule in rules:
            if rule["type"] != "reuse":
                continue
            for dname, hosts in self.eng.domains.items():
                for src in hosts:
                    for dst in hosts:
                        if src == dst:
                            continue
                        ports = sorted(self.ports_by_host.get(dst, set()) & set(rule["services"]))
                        if ports:
                            add(rule, dst, ports, src, None, (rule["id"], dname), dname)
        return insts

    # ---- probabilities -------------------------------------------------
    def instance_p(self, inst, persona):
        if persona.skill < inst.min_skill:
            return 0.0
        sk = self.cfg.settings["skill_adj"]
        p = inst.base_p * (inst.maturity if inst.uses_maturity else 1.0) * (sk["floor"] + sk["slope"] * persona.skill)
        if persona.needs_public_exploit and inst.uses_maturity and not inst.public:
            p *= persona.nonpublic_factor
        return min(0.99, p * self.p_scale)

    # ---- reachability --------------------------------------------------
    def reach(self, zsrc, zdst, ports, blocked):
        if zsrc == zdst:
            return True
        for f in self.flow_table.get((zsrc, zdst), ()):
            if f.id in blocked:
                continue
            if f.ports is None or any(p in f.ports for p in ports):
                return True
        return False

    def closure(self, vantage, active, blocked=frozenset(), chains=False):
        """Fixpoint of attacker access. Returns (comp: ip->level, chain: ip->tuple(instance idx))."""
        comp, chain, _ = self.closure_ex(vantage, active, blocked, chains)
        return comp, chain

    def closure_ex(self, vantage, active, blocked=frozenset(), chains=False):
        """As `closure`, also returning for every chain the source of each step (ip or 'vantage')."""
        comp, chain, csrc = {}, {}, {}
        zhost = {}  # zone -> one compromised host in it (reachability only depends on the zone)
        pending = list(active)
        zone = self.zone
        insts = self.instances
        changed = True
        while changed and pending:
            changed = False
            rest = []
            for i in pending:
                inst = insts[i]
                tz = zone.get(inst.target, "unknown")
                t = inst.type
                src = None
                if t in ("exploit", "credential"):
                    if self.reach(vantage, tz, inst.ports, blocked):
                        src = "vantage"
                    else:
                        for z, h in zhost.items():
                            if self.reach(z, tz, inst.ports, blocked):
                                src = h
                                break
                elif t == "local":
                    if comp.get(inst.target, 0) >= inst.req_level:
                        src = inst.target
                elif t == "reuse":
                    if comp.get(inst.src, 0) >= 2 and self.reach(zone.get(inst.src, "unknown"), tz, inst.ports, blocked):
                        src = inst.src
                elif t == "sniff":
                    if vantage == tz:
                        src = "vantage"
                    else:
                        src = zhost.get(tz)
                if src is None:
                    rest.append(i)
                    continue
                changed = True
                if comp.get(inst.target, 0) < inst.grants:
                    if inst.target not in comp:
                        zhost.setdefault(tz, inst.target)
                    comp[inst.target] = inst.grants
                    if chains:
                        base = () if src == "vantage" else chain.get(src, ())
                        sbase = () if src == "vantage" else csrc.get(src, ())
                        chain[inst.target] = base + (i,)
                        csrc[inst.target] = sbase + (src,)
            pending = rest
        return comp, chain, csrc

    def reached_jewels(self, comp):
        return [j for j in self.jewels if comp.get(j.host, 0) >= j.min_level]

    def worst_case(self, persona, mask=frozenset(), blocked=frozenset(), chains=False):
        """Everything that *can* succeed does (probabilities ignored, skill-gating kept)."""
        active = [i.idx for i in self.instances if i.idx not in mask and self.instance_p(i, persona) > 0]
        comp, chain = self.closure(persona.vantage, active, blocked, chains)
        return comp, chain

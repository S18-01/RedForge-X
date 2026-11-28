"""Glue: store + engagement + config -> model, simulation, fix candidates."""
from __future__ import annotations

from .fixes import generate_fixes
from .graph import Model
from .models import LEVEL_NAME
from .sim import Simulation


class Analysis:
    def __init__(self, store, eng, cfg, runs=None, seed=None, rho=None, p_scale=1.0):
        self.store, self.eng, self.cfg = store, eng, cfg
        self.findings = [f for f in store.findings() if f.status != "verified_closed"]
        self.names = {h.ip: h.hostname for h in store.hosts()}
        self.model = Model(eng, self.findings, store.services(), cfg.rules, cfg.personas, cfg, p_scale=p_scale)
        sc = {**cfg.settings["simulation"], **eng.simulation}
        self.runs = int(runs or sc["runs"])
        self.seed = int(sc["seed"] if seed is None else seed)
        self.rho = float(sc["correlation"] if rho is None else rho)
        self._sim = None
        self._fixes = None

    @property
    def sim(self):
        if self._sim is None:
            self._sim = Simulation(self.model, self.runs, self.seed, self.rho)
        return self._sim

    @property
    def fixes(self):
        if self._fixes is None:
            self._fixes = generate_fixes(self.model, self.cfg.fixes)
        return self._fixes

    def name(self, ip):
        n = self.names.get(ip, "")
        return f"{n.split('.')[0]} ({ip})" if n else ip

    def describe_chain(self, chain):
        steps = []
        for idx in chain:
            i = self.model.instances[idx]
            src = f"from {self.name(i.src)}: " if i.src else ""
            steps.append(f"{src}{i.rule_name} on {self.name(i.target)} -> {LEVEL_NAME[i.grants]}")
        return steps

"""Engagement file: scope, network zones, flows, credential domains, crown jewels."""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from typing import Optional

import yaml

from .models import LEVEL


class EngagementError(ValueError):
    pass


@dataclass
class Flow:
    id: str
    src: str
    dst: str
    ports: Optional[frozenset]  # None = any port
    name: str
    effort: Optional[float] = None  # hours to block/restrict; None = not offered as a fix


@dataclass
class Jewel:
    host: str
    min_level: int
    value: float
    name: str


def _ports(v):
    if v in (None, "*", "any"):
        return None
    if isinstance(v, int):
        return frozenset([v])
    return frozenset(int(p) for p in v)


@dataclass
class Engagement:
    name: str = "unnamed"
    authorized: list = field(default_factory=list)
    excluded: list = field(default_factory=list)
    zones: dict = field(default_factory=dict)  # zone -> [ip_network]
    flows: list = field(default_factory=list)
    domains: dict = field(default_factory=dict)  # credential domain -> [ip]
    jewels: list = field(default_factory=list)
    persona_weights: dict = field(default_factory=dict)
    vantage: dict = field(default_factory=dict)
    simulation: dict = field(default_factory=dict)

    @classmethod
    def open_scope(cls, name="startup (everything in the supplied scanner files)"):
        """Scope for people importing their OWN scanner output without an engagement file.
        Explicit opt-in only (`--no-engagement`): the files themselves define what is analyzed; no zones/flows/jewels."""
        e = cls(name=name)
        e.authorized = ["0.0.0.0/0", "::/0", "*"]
        return e

    # ---- loading -------------------------------------------------------
    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    @classmethod
    def from_dict(cls, d):
        e = cls(name=str(d.get("name", "unnamed")))
        e.authorized = [str(x) for x in d.get("authorized", [])]
        e.excluded = [str(x) for x in d.get("excluded", [])]
        for zname, zd in (d.get("zones") or {}).items():
            cidrs = (zd or {}).get("cidrs", []) if isinstance(zd, dict) else zd
            e.zones[zname] = [ipaddress.ip_network(c, strict=False) for c in (cidrs or [])]
        for n, f in enumerate(d.get("flows") or [], start=1):
            fid = str(f.get("id", f"F{n}"))
            e.flows.append(
                Flow(
                    id=fid,
                    src=f["from"],
                    dst=f["to"],
                    ports=_ports(f.get("ports")),
                    name=f.get("name", f"{f['from']} -> {f['to']}"),
                    effort=(float(f["fix_effort"]) if f.get("fix_effort") is not None else None),
                )
            )
        for dname, hosts in (d.get("credential_domains") or {}).items():
            e.domains[dname] = [str(h) for h in hosts]
        for j in d.get("crown_jewels") or []:
            lvl = LEVEL[str(j.get("min_level", "user"))]
            if lvl == 0:
                raise EngagementError("crown jewel min_level must be user or root")
            e.jewels.append(Jewel(str(j["host"]), lvl, float(j.get("value", 1.0)), str(j.get("name", j["host"]))))
        e.persona_weights = {k: float(v) for k, v in (d.get("personas") or {}).items()}
        e.vantage = dict(d.get("vantage") or {})
        e.simulation = dict(d.get("simulation") or {})
        ids = [f.id for f in e.flows]
        if len(ids) != len(set(ids)):
            raise EngagementError("duplicate flow ids")
        return e

    # ---- scope guard ---------------------------------------------------
    @staticmethod
    def _match(entry, ip, hostname):
        entry = entry.strip()
        try:
            net = ipaddress.ip_network(entry, strict=False)
            try:
                return ipaddress.ip_address(ip) in net
            except ValueError:
                return False
        except ValueError:
            pass
        if hostname:
            return fnmatch.fnmatch(hostname.lower(), entry.lower())
        return False

    def in_scope(self, ip, hostname=""):
        """Fail closed: nothing is in scope unless an authorized entry matches and no exclusion does."""
        if any(self._match(x, ip, hostname) for x in self.excluded):
            return False
        return any(self._match(x, ip, hostname) for x in self.authorized)

    def target_in_scope(self, target):
        """True only if an IP, or EVERY address of a CIDR, is authorized and nothing excluded overlaps it (fails closed)."""
        try:
            net = ipaddress.ip_network(target.strip(), strict=False)
        except ValueError:
            return False
        for x in self.excluded:
            try:
                if net.overlaps(ipaddress.ip_network(x.strip(), strict=False)):
                    return False
            except ValueError:
                continue
        for a in self.authorized:
            try:
                auth = ipaddress.ip_network(a.strip(), strict=False)
            except ValueError:
                continue
            if net.version == auth.version and net.subnet_of(auth):
                return True
        return False

    def require_scope(self, ip, hostname=""):
        if not self.in_scope(ip, hostname):
            raise EngagementError(f"{ip} is outside the authorized scope of engagement '{self.name}'")

    # ---- topology ------------------------------------------------------
    def zone_of(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        for z, nets in self.zones.items():
            if any(addr in n for n in nets):
                return z
        return "unknown"

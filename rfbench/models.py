from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

LEVEL = {"none": 0, "user": 1, "root": 2}
LEVEL_NAME = {0: "none", 1: "user", 2: "root"}

STATUSES = ("detected", "fix_claimed", "verified_closed", "regressed")


@dataclass
class Host:
    ip: str
    hostname: str = ""
    os: str = ""


@dataclass
class Service:
    ip: str
    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""


@dataclass
class RawFinding:
    """One tool's observation, before cross-tool deduplication."""

    ip: str
    port: Optional[int]
    tag: str
    title: str
    source: str  # nmap | nessus
    evidence_type: str  # banner | observed | nmap_nse | nessus_remote | nessus_credentialed | safe_check | pcap
    cves: list = field(default_factory=list)
    cvss: Optional[float] = None
    product: str = ""
    version: str = ""
    detail: str = ""


@dataclass
class Finding:
    id: str
    ip: str
    port: Optional[int]
    tag: str
    title: str
    cves: list
    cvss: Optional[float]
    evidence: list  # [{"source":..., "type":..., "detail":...}]
    confidence: float
    status: str = "detected"
    product: str = ""
    version: str = ""

    @property
    def evidence_types(self):
        return sorted({e["type"] for e in self.evidence})

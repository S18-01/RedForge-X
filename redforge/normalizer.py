import hashlib
import json

from pydantic import BaseModel, Field

from redforge.nessus_parser import NessusFinding


SEVERITY_LABELS = {
    0: "informational",
    1: "low",
    2: "medium",
    3: "high",
    4: "critical",
}


class NormalizedFinding(BaseModel):
    finding_id: str
    host_address: str
    port: int
    protocol: str
    plugin_id: str
    title: str
    severity: str
    cvss_score: float | None = None
    cves: list[str] = Field(default_factory=list)
    description: str = ""
    solution: str = ""
    evidence: str = ""


def normalize_nessus(finding: NessusFinding) -> NormalizedFinding:
    identity = {
        "host": finding.host_address.strip().lower(),
        "port": finding.port,
        "protocol": finding.protocol.strip().lower(),
        "plugin_id": finding.plugin_id.strip(),
    }

    finding_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return NormalizedFinding(
        finding_id=finding_id,
        host_address=identity["host"],
        port=finding.port,
        protocol=identity["protocol"],
        plugin_id=identity["plugin_id"],
        title=finding.title.strip(),
        severity=SEVERITY_LABELS[finding.severity],
        cvss_score=finding.cvss_score,
        cves=sorted(set(cve.upper() for cve in finding.cves)),
        description=finding.description.strip(),
        solution=finding.solution.strip(),
        evidence=finding.plugin_output.strip(),
    )


def deduplicate_findings(
    findings: list[NormalizedFinding],
) -> list[NormalizedFinding]:
    unique = {}

    for finding in findings:
        unique[finding.finding_id] = finding

    return list(unique.values())

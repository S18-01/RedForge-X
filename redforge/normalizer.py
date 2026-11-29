from redforge.nuclei_parser import NucleiFinding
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


def normalize_nuclei(finding: "NucleiFinding") -> NormalizedFinding:
    """Convert a Nuclei HTTP finding into the shared vulnerability model."""
    identity = {
        "host": finding.host_address.strip().lower(),
        "port": finding.port,
        "protocol": finding.protocol.strip().lower(),
        "plugin_id": f"NUCLEI:{finding.template_id.strip()}",
    }

    finding_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return NormalizedFinding(
        finding_id=finding_id,
        host_address=identity["host"],
        port=identity["port"],
        protocol=identity["protocol"],
        plugin_id=identity["plugin_id"],
        title=finding.title.strip(),
        severity=finding.severity,
        cves=sorted(set(cve.upper() for cve in finding.cves)),
        description=f"Nuclei template: {finding.template_id}",
        solution="",
        evidence=f"Matched URL: {finding.matched_at}; Matcher: {finding.evidence}",
    )


def normalize_trivy(finding: "TrivyFinding") -> NormalizedFinding:
    """Normalize a Trivy package vulnerability into a RedForge finding."""
    identity = {
        "target": finding.target.strip().lower(),
        "package": finding.package_name.strip().lower(),
        "installed_version": finding.installed_version.strip(),
        "vulnerability": finding.vulnerability_id.strip().upper(),
    }

    finding_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode("utf-8")
    ).hexdigest()

    evidence = (
        ("Kind: lang; " if finding.lang else "")
        + f"Target: {finding.target}; "
        f"Package: {finding.package_name}; "
        f"Installed: {finding.installed_version}; "
        f"Fixed: {finding.fixed_version or 'Not available'}"
    )

    return NormalizedFinding(
        finding_id=finding_id,
        host_address=identity["target"],
        port=0,
        protocol="package",
        plugin_id=f"TRIVY:{identity['package']}:{identity['vulnerability']}",
        title=finding.title.strip(),
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cves=(
            [identity["vulnerability"]]
            if identity["vulnerability"].startswith("CVE-")
            else []
        ),
        description=finding.description.strip(),
        solution=(
            f"Upgrade {finding.package_name} to {finding.fixed_version}"
            if finding.fixed_version
            else "Review vendor advisory for remediation"
        ),
        evidence=evidence,
    )

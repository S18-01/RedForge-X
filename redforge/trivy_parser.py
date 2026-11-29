import hashlib
import json
from pathlib import Path

from pydantic import BaseModel, Field


SEVERITIES = {
    "UNKNOWN": "informational",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


class TrivyFinding(BaseModel):
    target: str
    vulnerability_id: str
    package_name: str
    installed_version: str
    fixed_version: str = ""
    severity: str
    title: str
    description: str = ""
    package_type: str = ""
    lang: bool = False
    cvss_score: float | None = Field(default=None, ge=0, le=10)


def parse_trivy(path: str | Path) -> tuple[list[TrivyFinding], str]:
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    try:
        report = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid Trivy JSON report") from exc

    if not isinstance(report, dict):
        raise ValueError("Trivy report must be a JSON object")

    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report must contain a Results array")

    artifact = str(report.get("ArtifactName") or "").strip()
    findings = []

    for result_index, result in enumerate(results, 1):
        if not isinstance(result, dict):
            raise ValueError(f"Invalid Trivy result {result_index}")

        target = result.get("Target")
        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"Missing target in result {result_index}")

        # Language-package results use a label like "Node.js" as Target; name them after the scanned image.
        is_lang = result.get("Class") == "lang-pkgs"
        if artifact and is_lang:
            target = artifact

        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Invalid Trivy vulnerabilities array")

        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise ValueError("Invalid Trivy vulnerability")

            vulnerability_id = item.get("VulnerabilityID")
            package_name = item.get("PkgName")
            installed_version = item.get("InstalledVersion")

            if not all(
                isinstance(value, str) and value.strip()
                for value in (
                    vulnerability_id,
                    package_name,
                    installed_version,
                )
            ):
                raise ValueError("Missing Trivy vulnerability identity")

            severity = str(item.get("Severity", "UNKNOWN")).upper()

            if severity not in SEVERITIES:
                raise ValueError(f"Invalid Trivy severity: {severity}")

            findings.append(
                TrivyFinding(
                    target=target.strip(),
                    vulnerability_id=vulnerability_id.strip().upper(),
                    package_name=package_name.strip(),
                    installed_version=installed_version.strip(),
                    fixed_version=str(item.get("FixedVersion") or ""),
                    severity=SEVERITIES[severity],
                    title=str(item.get("Title") or vulnerability_id),
                    description=str(item.get("Description") or ""),
                    package_type=str(result.get("Type") or ""),
                    lang=is_lang,
                )
            )

    return findings, digest

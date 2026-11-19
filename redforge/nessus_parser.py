import hashlib
from pathlib import Path

from defusedxml import ElementTree as ET
from pydantic import BaseModel, Field


class NessusFinding(BaseModel):
    host_address: str
    port: int = Field(ge=0, le=65535)
    protocol: str
    plugin_id: str
    title: str
    severity: int = Field(ge=0, le=4)
    cvss_score: float | None = None
    cves: list[str] = Field(default_factory=list)
    description: str = ""
    solution: str = ""
    plugin_output: str = ""


def parse_nessus(path: str | Path) -> tuple[list[NessusFinding], str]:
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    root = ET.fromstring(raw)

    if root.tag != "NessusClientData_v2":
        raise ValueError("Expected a NessusClientData_v2 XML document")

    findings = []

    for host in root.findall(".//ReportHost"):
        properties = {
            tag.get("name"): tag.text
            for tag in host.findall("./HostProperties/tag")
        }

        address = properties.get("host-ip") or host.get("name")
        if not address:
            continue

        for item in host.findall("ReportItem"):
            score_text = item.findtext("cvss3_base_score")
            if score_text is None:
                score_text = item.findtext("cvss_base_score")

            findings.append(
                NessusFinding(
                    host_address=address,
                    port=int(item.get("port", "0")),
                    protocol=item.get("protocol", "tcp"),
                    plugin_id=item.get("pluginID", ""),
                    title=item.get("pluginName", "Unknown finding"),
                    severity=int(item.get("severity", "0")),
                    cvss_score=float(score_text) if score_text else None,
                    cves=[
                        cve.text.strip()
                        for cve in item.findall("cve")
                        if cve.text
                    ],
                    description=item.findtext("description") or "",
                    solution=item.findtext("solution") or "",
                    plugin_output=item.findtext("plugin_output") or "",
                )
            )

    return findings, digest

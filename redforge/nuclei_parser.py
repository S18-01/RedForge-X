import hashlib
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, Field


SEVERITIES = {
    "info", "informational", "low", "medium", "high", "critical"
}


class NucleiFinding(BaseModel):
    host_address: str
    port: int = Field(ge=1, le=65535)
    protocol: str
    template_id: str
    title: str
    severity: str
    matched_at: str
    cves: list[str] = Field(default_factory=list)
    evidence: str = ""


def parse_nuclei(path: str | Path) -> tuple[list[NucleiFinding], str]:
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    findings = []

    for line_number, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue

        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("Expected a JSON object")

            info = item.get("info") or {}
            if not isinstance(info, dict):
                raise ValueError("Invalid info object")

            target = item.get("matched-at") or item.get("host")
            if not isinstance(target, str) or not target.strip():
                raise ValueError("Missing target")

            # Network templates (tcp, ssl, dns...) report a bare "host:port".
            bare_host_port = "://" not in target
            parsed = urlsplit(("tcp://" + target.strip()) if bare_host_port else target)
            if not bare_host_port and parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("Only HTTP/HTTPS targets are supported")

            hostname = parsed.hostname
            if not hostname:
                raise ValueError("Missing hostname")

            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError("Invalid target port") from exc

            if bare_host_port:
                if port is None:
                    raise ValueError("Network target has no port")
            else:
                port = port or (443 if parsed.scheme.lower() == "https" else 80)

            severity = str(info.get("severity", "info")).lower()
            if severity not in SEVERITIES:
                raise ValueError("Invalid severity")

            classification = info.get("classification") or {}
            if not isinstance(classification, dict):
                raise ValueError("Invalid classification")

            raw_cves = classification.get("cve-id") or []
            if isinstance(raw_cves, str):
                raw_cves = [raw_cves]
            if not isinstance(raw_cves, list):
                raise ValueError("Invalid CVE list")

            template_id = item.get("template-id")
            if not isinstance(template_id, str) or not template_id.strip():
                raise ValueError("Missing template-id")

            findings.append(
                NucleiFinding(
                    host_address=hostname.lower(),
                    port=port,
                    protocol="tcp",
                    template_id=template_id.strip(),
                    title=str(info.get("name") or template_id),
                    severity="informational" if severity == "info" else severity,
                    matched_at=target,
                    cves=sorted({
                        cve.strip().upper()
                        for cve in raw_cves
                        if isinstance(cve, str) and cve.strip()
                    }),
                    evidence=str(item.get("matcher-name") or target),
                )
            )

        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Invalid Nuclei finding at line {line_number}: {exc}"
            ) from exc

    return findings, digest

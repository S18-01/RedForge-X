from pathlib import Path

from sqlalchemy.orm import Session

from redforge.evidence_service import record_nessus_evidence
from redforge.normalizer import deduplicate_findings, normalize_nuclei
from redforge.nuclei_parser import parse_nuclei
from redforge.pg_models import HostRecord, ScanImport, VulnerabilityRecord


def ingest_nuclei(db: Session, path: str | Path) -> dict:
    """Import Nuclei findings and their evidence in one transaction."""
    raw_findings, digest = parse_nuclei(path)

    if db.get(ScanImport, digest) is not None:
        return {"status": "duplicate", "imported": 0, "sha256": digest}

    findings = deduplicate_findings([
        normalize_nuclei(finding) for finding in raw_findings
    ])

    imported = 0

    for finding in findings:
        if db.get(HostRecord, finding.host_address) is None:
            db.add(HostRecord(address=finding.host_address))
            db.flush()

        record = db.get(VulnerabilityRecord, finding.finding_id)

        if record is None:
            db.add(VulnerabilityRecord(**finding.model_dump()))
            imported += 1
        else:
            for key, value in finding.model_dump().items():
                setattr(record, key, value)

    db.add(ScanImport(sha256=digest, source="nuclei"))
    db.flush()

    for finding in findings:
        record_nessus_evidence(db, finding, digest, source="nuclei")

    db.commit()

    return {
        "status": "imported",
        "imported": imported,
        "sha256": digest,
        "message": (
            f"{imported} new findings added"
            if imported
            else "File processed; every finding was already in the database"
        ),
    }

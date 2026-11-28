from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from redforge.evidence_service import (
    flush_evidence_cache,
    new_evidence_cache,
    record_nessus_evidence,
)
from redforge.normalizer import deduplicate_findings, normalize_trivy
from redforge.pg_models import HostRecord, ScanImport, VulnerabilityRecord
from redforge.trivy_parser import parse_trivy


def ingest_trivy(db: Session, path: str | Path) -> dict:
    """Import Trivy vulnerabilities and evidence in one transaction."""
    raw_findings, digest = parse_trivy(path)

    if db.get(ScanImport, digest) is not None:
        return {
            "status": "duplicate",
            "imported": 0,
            "sha256": digest,
        }

    findings = deduplicate_findings([
        normalize_trivy(finding) for finding in raw_findings
    ])

    imported = 0

    known_hosts = set(db.scalars(select(HostRecord.address)))
    for address in sorted({f.host_address for f in findings} - known_hosts):
        db.add(HostRecord(address=address))
    db.flush()

    existing_records = {}
    ids = [finding.finding_id for finding in findings]
    for start in range(0, len(ids), 1000):
        for record in db.scalars(
            select(VulnerabilityRecord).where(
                VulnerabilityRecord.finding_id.in_(ids[start : start + 1000])
            )
        ):
            existing_records[record.finding_id] = record

    for finding in findings:
        record = existing_records.get(finding.finding_id)

        if record is None:
            db.add(VulnerabilityRecord(**finding.model_dump()))
            imported += 1
        else:
            for key, value in finding.model_dump().items():
                setattr(record, key, value)

    db.add(ScanImport(sha256=digest, source="trivy"))
    db.flush()

    cache = new_evidence_cache(db, {f.host_address for f in findings})
    for finding in findings:
        record_nessus_evidence(
            db,
            finding,
            digest,
            source="trivy",
            cache=cache,
        )
    flush_evidence_cache(db, cache, digest)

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

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import CanonicalFindingRecord, FindingObservationRecord
from redforge.evidence_service import record_nessus_evidence
from redforge.normalizer import NormalizedFinding
from redforge.pg_models import HostRecord, ScanImport


def test_two_scans_share_canonical_finding_and_preserve_observations():
    host = "192.0.2.251"
    scan_a = "a" * 64
    scan_b = "b" * 64

    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(bind=connection, autoflush=False) as db:
                db.add(HostRecord(address=host))
                db.add_all([
                    ScanImport(sha256=scan_a, source="nessus"),
                    ScanImport(sha256=scan_b, source="nessus"),
                ])
                db.flush()

                for digest, evidence in [
                    (scan_a, "First scan evidence"),
                    (scan_b, "Second scan evidence"),
                ]:
                    finding = NormalizedFinding(
                        finding_id="c" * 64,
                        host_address=host,
                        port=443,
                        protocol="tcp",
                        plugin_id="12345",
                        title="Cross-scan test vulnerability",
                        severity="high",
                        cves=["CVE-2021-41773"],
                        evidence=evidence,
                    )

                    record_nessus_evidence(db, finding, digest)
                    db.flush()

                canonical_count = db.scalar(
                    select(func.count())
                    .select_from(CanonicalFindingRecord)
                    .where(CanonicalFindingRecord.host_address == host)
                )

                observations = db.scalars(
                    select(FindingObservationRecord)
                    .join(CanonicalFindingRecord)
                    .where(CanonicalFindingRecord.host_address == host)
                ).all()

                assert canonical_count == 1
                assert len(observations) == 2
                assert {o.import_sha256 for o in observations} == {
                    scan_a, scan_b
                }
                assert {o.evidence for o in observations} == {
                    "First scan evidence",
                    "Second scan evidence",
                }

        finally:
            transaction.rollback()

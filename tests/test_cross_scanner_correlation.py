from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import CanonicalFindingRecord, FindingObservationRecord
from redforge.evidence_service import record_nessus_evidence
from redforge.normalizer import NormalizedFinding
from redforge.pg_models import HostRecord, ScanImport


def test_nessus_and_nuclei_share_canonical_finding():
    host = "192.0.2.252"
    scan_nessus = uuid4().hex * 2
    scan_nuclei = uuid4().hex * 2

    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(bind=connection, autoflush=False) as db:
                db.add(HostRecord(address=host))
                db.add_all([
                    ScanImport(sha256=scan_nessus, source="nessus"),
                    ScanImport(sha256=scan_nuclei, source="nuclei"),
                ])
                db.flush()

                for source, digest, plugin, evidence in [
                    ("nessus", scan_nessus, "12345", "Nessus plugin output"),
                    ("nuclei", scan_nuclei, "NUCLEI:CVE-2021-41773", "Nuclei matcher output"),
                ]:
                    finding = NormalizedFinding(
                        finding_id="c" * 64,
                        host_address=host,
                        port=443,
                        protocol="tcp",
                        plugin_id=plugin,
                        title="Apache Path Traversal",
                        severity="high",
                        cves=["CVE-2021-41773"],
                        evidence=evidence,
                    )

                    record_nessus_evidence(
                        db, finding, digest, source=source
                    )
                    db.flush()

                canonical = db.scalars(
                    select(CanonicalFindingRecord).where(
                        CanonicalFindingRecord.host_address == host
                    )
                ).all()

                observations = db.scalars(
                    select(FindingObservationRecord)
                    .join(CanonicalFindingRecord)
                    .where(CanonicalFindingRecord.host_address == host)
                ).all()

                assert len(canonical) == 1
                assert len(observations) == 2
                assert {o.source for o in observations} == {"nessus", "nuclei"}
                assert {o.evidence for o in observations} == {
                    "Nessus plugin output",
                    "Nuclei matcher output",
                }

        finally:
            transaction.rollback()

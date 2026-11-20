import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import FindingObservationRecord
from redforge.evidence_service import record_nessus_evidence
from redforge.normalizer import NormalizedFinding
from redforge.pg_models import HostRecord, ScanImport


def test_duplicate_evidence_within_same_transaction():
    unique_id = uuid.uuid4().hex
    host = f"dedup-{unique_id[:12]}.example.test"
    digest = uuid.uuid4().hex + uuid.uuid4().hex

    finding = NormalizedFinding(
        finding_id=uuid.uuid4().hex,
        host_address=host,
        port=443,
        protocol="tcp",
        plugin_id="TEST-DEDUP",
        title="Duplicate evidence regression",
        severity="high",
        cves=["CVE-2021-41773"],
        evidence="Identical scanner evidence",
    )

    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
                autoflush=False,
            ) as db:
                db.add(HostRecord(address=host))
                db.add(ScanImport(sha256=digest, source="nessus"))
                db.flush()

                record_nessus_evidence(db, finding, digest)
                record_nessus_evidence(db, finding, digest)

                db.flush()

                count = db.scalar(
                    select(func.count())
                    .select_from(FindingObservationRecord)
                    .where(
                        FindingObservationRecord.import_sha256 == digest
                    )
                )

                assert count == 1

        finally:
            transaction.rollback()

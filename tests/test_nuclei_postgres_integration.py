from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import FindingObservationRecord
from redforge.nuclei_ingest import ingest_nuclei
from redforge.pg_models import ScanImport, VulnerabilityRecord


def test_nuclei_ingestion_and_duplicate_detection():
    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as db:
                path = "data/sample/nuclei.jsonl"

                first = ingest_nuclei(db, path)

                assert first["status"] == "imported"
                assert first["imported"] == 2

                scan = db.get(ScanImport, first["sha256"])
                assert scan is not None
                assert scan.source == "nuclei"

                observations_before = db.scalar(
                    select(func.count())
                    .select_from(FindingObservationRecord)
                    .where(
                        FindingObservationRecord.import_sha256 == first["sha256"]
                    )
                )

                assert observations_before == 2

                second = ingest_nuclei(db, path)

                assert second["status"] == "duplicate"
                assert second["imported"] == 0

                observations_after = db.scalar(
                    select(func.count())
                    .select_from(FindingObservationRecord)
                    .where(
                        FindingObservationRecord.import_sha256 == first["sha256"]
                    )
                )

                assert observations_after == observations_before

                vulnerabilities = db.scalars(
                    select(VulnerabilityRecord).where(
                        VulnerabilityRecord.plugin_id.like("NUCLEI:%")
                    )
                ).all()

                assert len(vulnerabilities) >= 2

        finally:
            transaction.rollback()

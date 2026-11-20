from pathlib import Path
from tempfile import TemporaryDirectory

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import CanonicalFindingRecord, FindingObservationRecord
from redforge.nessus_ingest import ingest_nessus
from redforge.pg_models import ScanImport


def test_nessus_ingestion_records_evidence_and_rolls_back():
    original = Path("data/sample/nessus.nessus").read_text(encoding="utf-8")

    with TemporaryDirectory() as directory:
        sample = Path(directory) / "integration.nessus"
        sample.write_text(
            original.replace(
                "</NessusClientData_v2>",
                "<!-- RedForge automated integration test -->\n</NessusClientData_v2>",
            ),
            encoding="utf-8",
        )

        with engine.connect() as connection:
            transaction = connection.begin()

            try:
                with Session(
                    bind=connection,
                    join_transaction_mode="create_savepoint",
                ) as db:
                    result = ingest_nessus(db, sample)

                    assert result["status"] == "imported"
                    assert db.get(ScanImport, result["sha256"]) is not None

                    canonical_count = db.scalar(
                        select(func.count()).select_from(CanonicalFindingRecord)
                    )
                    observation_count = db.scalar(
                        select(func.count()).select_from(FindingObservationRecord)
                    )

                    assert canonical_count > 0
                    assert observation_count > 0

            finally:
                transaction.rollback()

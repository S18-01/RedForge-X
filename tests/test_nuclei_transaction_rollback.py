from unittest.mock import patch

import pytest
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.nuclei_ingest import ingest_nuclei
from redforge.pg_models import ScanImport


def test_nuclei_ingestion_failure_rolls_back():
    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
                autoflush=False,
            ) as db:
                def simulate_failure(*args, **kwargs):
                    raise RuntimeError("Simulated evidence failure")

                with patch(
                    "redforge.nuclei_ingest.record_nessus_evidence",
                    side_effect=simulate_failure,
                ):
                    with pytest.raises(
                        RuntimeError,
                        match="Simulated evidence failure",
                    ):
                        ingest_nuclei(
                            db,
                            "data/sample/nuclei.jsonl",
                        )

                db.rollback()

                assert db.get(
                    ScanImport,
                    "b3ec87d7d1b9743264548707f72d77628bea3b9b558bc0bbb3532a39b7ec6928",
                ) is None

        finally:
            transaction.rollback()

from sqlalchemy import select
from sqlalchemy.orm import Session

from redforge.database import engine
from redforge.evidence_models import (
    CanonicalFindingRecord,
    FindingObservationRecord,
)
from redforge.normalizer import normalize_trivy
from redforge.pg_models import ScanImport, VulnerabilityRecord
from redforge.trivy_ingest import ingest_trivy
from redforge.trivy_parser import parse_trivy


SAMPLE = "data/sample/trivy.json"


def test_trivy_parser():
    findings, digest = parse_trivy(SAMPLE)

    assert len(findings) == 3
    assert len(digest) == 64
    assert {f.package_name for f in findings} == {
        "openssl", "libssl", "curl"
    }
    assert {f.severity for f in findings} == {
        "high", "critical"
    }


def test_trivy_normalization():
    findings, _ = parse_trivy(SAMPLE)
    normalized = [normalize_trivy(f) for f in findings]

    assert len({f.finding_id for f in normalized}) == 3
    assert all(f.protocol == "package" for f in normalized)
    assert all(f.port == 0 for f in normalized)
    assert all(f.plugin_id.startswith("TRIVY:") for f in normalized)
    assert "openssl" in normalized[0].evidence


def test_trivy_postgres_ingestion_and_correlation():
    with engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
                autoflush=False,
            ) as db:
                first = ingest_trivy(db, SAMPLE)

                assert first["status"] == "imported"
                assert first["imported"] == 3

                scan = db.get(ScanImport, first["sha256"])
                assert scan is not None
                assert scan.source == "trivy"

                observations = db.scalars(
                    select(FindingObservationRecord).where(
                        FindingObservationRecord.import_sha256
                        == first["sha256"]
                    )
                ).all()

                assert len(observations) == 3

                canonical_ids = {o.finding_id for o in observations}
                assert len(canonical_ids) == 3

                canonical = db.scalars(
                    select(CanonicalFindingRecord).where(
                        CanonicalFindingRecord.id.in_(canonical_ids)
                    )
                ).all()

                assert len(canonical) == 3
                assert len({c.component_key for c in canonical}) == 3

                second = ingest_trivy(db, SAMPLE)

                assert second["status"] == "duplicate"
                assert second["imported"] == 0

                after = db.scalars(
                    select(FindingObservationRecord).where(
                        FindingObservationRecord.import_sha256
                        == first["sha256"]
                    )
                ).all()

                assert len(after) == 3

        finally:
            transaction.rollback()

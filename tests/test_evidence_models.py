from sqlalchemy import UniqueConstraint

from redforge.evidence_models import (
    CanonicalFindingRecord,
    FindingObservationRecord,
)
from redforge.pg_models import Base


def test_evidence_tables_registered():
    assert "canonical_findings" in Base.metadata.tables
    assert "finding_observations" in Base.metadata.tables


def test_observation_foreign_keys():
    table = FindingObservationRecord.__table__
    targets = {fk.target_fullname for fk in table.foreign_keys}

    assert "canonical_findings.id" in targets
    assert "imports.sha256" in targets


def test_observation_uniqueness_is_scoped_to_import():
    table = FindingObservationRecord.__table__
    constraints = [
        set(constraint.columns.keys())
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    ]

    assert {
        "finding_id",
        "import_sha256",
        "source",
        "observation_hash",
    } in constraints


def test_canonical_fingerprint_is_unique():
    column = CanonicalFindingRecord.__table__.c.fingerprint
    assert column.unique is True
    assert column.nullable is False

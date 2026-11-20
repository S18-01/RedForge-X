import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from redforge.correlation import canonical_fingerprint
from redforge.evidence_models import (
    CanonicalFindingRecord,
    FindingObservationRecord,
)
from redforge.normalizer import NormalizedFinding


def record_nessus_evidence(
    db: Session,
    finding: NormalizedFinding,
    import_sha256: str,
source: str = "nessus",
) -> None:
    """Stage canonical finding and observation records in the caller's transaction."""
    component_key = f"{finding.protocol}/{finding.port}"

    if source == "trivy":
        package_identity = finding.plugin_id.removeprefix("TRIVY:")
        package_name = package_identity.rsplit(":", 1)[0]
        component_key = f"package:{package_name}"
    vulnerability_keys = finding.cves or [finding.plugin_id if source == "nuclei" else f"NESSUS:{finding.plugin_id}"]

    for vulnerability_key in vulnerability_keys:
        fingerprint = canonical_fingerprint(
            finding.host_address,
            component_key,
            vulnerability_key,
        )

        canonical = db.scalar(
            select(CanonicalFindingRecord).where(
                CanonicalFindingRecord.fingerprint == fingerprint
            )
        )

        if canonical is None:
            canonical = CanonicalFindingRecord(
                fingerprint=fingerprint,
                host_address=finding.host_address,
                component_key=component_key,
                vulnerability_key=vulnerability_key,
                title=finding.title,
            )
            db.add(canonical)
            db.flush()

        observation_hash = hashlib.sha256(
            finding.evidence.encode("utf-8")
        ).hexdigest()

        existing = db.scalar(
            select(FindingObservationRecord).where(
                FindingObservationRecord.finding_id == canonical.id,
                FindingObservationRecord.import_sha256 == import_sha256,
                FindingObservationRecord.source == source,
                FindingObservationRecord.observation_hash == observation_hash,
            )
        )

        if existing is None:
            db.add(
                FindingObservationRecord(
                    finding_id=canonical.id,
                    import_sha256=import_sha256,
                    source=source,
                    source_finding_id=finding.finding_id,
                    observation_hash=observation_hash,
                    evidence=finding.evidence,
                )
            )
            db.flush()

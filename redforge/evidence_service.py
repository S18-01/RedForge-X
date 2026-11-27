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
    cache: dict | None = None,
) -> None:
    """Stage canonical finding and observation records in the caller's transaction.

    Pass a ``cache`` from ``new_evidence_cache`` for bulk imports of a brand-new
    file: it avoids one lookup query per finding.
    """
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

        if cache is not None:
            canonical = cache["canonical"].get(fingerprint)
        else:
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
            if cache is not None:
                cache["canonical"][fingerprint] = canonical
            else:
                db.flush()

        observation_hash = hashlib.sha256(
            finding.evidence.encode("utf-8")
        ).hexdigest()

        if cache is not None:
            # The import is new, so only this batch can hold a duplicate.
            seen_key = (fingerprint, source, observation_hash)
            existing = seen_key in cache["seen"]
            cache["seen"].add(seen_key)
        else:
            existing = db.scalar(
                select(FindingObservationRecord).where(
                    FindingObservationRecord.finding_id == canonical.id,
                    FindingObservationRecord.import_sha256 == import_sha256,
                    FindingObservationRecord.source == source,
                    FindingObservationRecord.observation_hash == observation_hash,
                )
            )

        if not existing:
            if cache is not None:
                cache["pending"].append(
                    (canonical, source, finding.finding_id, observation_hash, finding.evidence)
                )
            else:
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


def new_evidence_cache(db: Session, host_addresses) -> dict:
    """Preload canonical findings for the given hosts (one query per host chunk)."""
    canonical: dict = {}
    hosts = sorted(set(host_addresses))
    for start in range(0, len(hosts), 500):
        chunk = hosts[start : start + 500]
        for record in db.scalars(
            select(CanonicalFindingRecord).where(
                CanonicalFindingRecord.host_address.in_(chunk)
            )
        ):
            canonical[record.fingerprint] = record
    return {"canonical": canonical, "seen": set(), "pending": []}


def flush_evidence_cache(db: Session, cache: dict, import_sha256: str) -> None:
    """Write staged canonical findings and observations in two batched flushes."""
    db.flush()  # one batched INSERT for all new canonical findings
    for canonical, source, source_finding_id, observation_hash, evidence in cache["pending"]:
        db.add(
            FindingObservationRecord(
                finding_id=canonical.id,
                import_sha256=import_sha256,
                source=source,
                source_finding_id=source_finding_id,
                observation_hash=observation_hash,
                evidence=evidence,
            )
        )
    db.flush()
    cache["pending"].clear()

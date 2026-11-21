from redforge.confidence import calculate_evidence_confidence
from redforge.risk_scoring import calculate_risk_score
from redforge.pg_models import VulnerabilityRecord
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from redforge.database import get_db
from redforge.evidence_models import CanonicalFindingRecord, FindingObservationRecord

router = APIRouter(prefix="/api", tags=["correlated-findings"])

@router.get("/correlated-findings")
def list_correlated_findings(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    total = db.query(func.count(CanonicalFindingRecord.id)).scalar() or 0

    findings = (
        db.query(CanonicalFindingRecord)
        .order_by(CanonicalFindingRecord.id)
        .offset(offset)
        .limit(limit)
        .all()
    )

    ids = [finding.id for finding in findings]
    observations = (
        db.query(FindingObservationRecord)
        .filter(FindingObservationRecord.finding_id.in_(ids))
        .all()
        if ids else []
    )

    grouped = {}
    for observation in observations:
        grouped.setdefault(observation.finding_id, []).append(observation)

    # Resolve scanner records in a single batch, not one query per finding.
    source_ids = {obs.source_finding_id for obs in observations}
    vulnerabilities = (
        db.query(VulnerabilityRecord)
        .filter(VulnerabilityRecord.finding_id.in_(source_ids))
        .all()
        if source_ids else []
    )
    by_source_id = {record.finding_id: record for record in vulnerabilities}

    def risk_for(finding):
        candidates = []
        for obs in grouped.get(finding.id, []):
            record = by_source_id.get(obs.source_finding_id)
            if record is None or record.host_address != finding.host_address:
                continue
            try:
                candidates.append(calculate_risk_score(record.severity, record.cvss_score))
            except (ValueError, TypeError):
                # A malformed CVSS must not crash the entire findings API.
                candidates.append(calculate_risk_score(record.severity))
        scored = [item for item in candidates if item["risk_score"] is not None]
        if not scored:
            return calculate_risk_score(None)
        # Prefer a valid scanner CVSS score over severity-only estimates.
        cvss = [item for item in scored if item["scoring_method"] == "cvss"]
        return max(cvss or scored, key=lambda item: item["risk_score"])

    return {
        "count": total,
        "limit": limit,
        "offset": offset,
        "findings": [
            {
                "id": finding.id,
                "host_address": finding.host_address,
                "component": finding.component_key,
                "vulnerability_key": finding.vulnerability_key,
                "title": finding.title,
                "sources": sorted({
                    observation.source
                    for observation in grouped.get(finding.id, [])
                }),
                "evidence_count": len(grouped.get(finding.id, [])),
                **risk_for(finding),
                **calculate_evidence_confidence(
                    observation.source
                    for observation in grouped.get(finding.id, [])
                ),
            }
            for finding in findings
        ],
    }


from redforge.confidence import calculate_evidence_confidence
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
                **calculate_evidence_confidence(
                    observation.source
                    for observation in grouped.get(finding.id, [])
                ),
            }
            for finding in findings
        ],
    }


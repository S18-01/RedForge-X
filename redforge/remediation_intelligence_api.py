"""Read-only remediation planning endpoint."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from redforge.database import get_db
from redforge.pg_models import ServiceRecord, VulnerabilityRecord
from redforge.path_intelligence import build_exposure_assessments
from redforge.remediation_intelligence import build_remediation_plan

router = APIRouter(prefix='/api', tags=['remediation-intelligence'])


@router.get('/remediation/intelligence')
def remediation_intelligence(
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    assessments = build_exposure_assessments(
        db.query(VulnerabilityRecord).all(), db.query(ServiceRecord).all()
    )
    plan = build_remediation_plan(assessments)
    actions = plan.pop('actions')
    return {**plan, 'limit': limit, 'offset': offset, 'actions': actions[offset:offset + limit]}

"""Read-only, evidence-linked attack-surface triage endpoint."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from redforge.database import get_db
from redforge.pg_models import ServiceRecord, VulnerabilityRecord
from redforge.path_intelligence import build_exposure_assessments

router = APIRouter(prefix='/api', tags=['attack-surface-intelligence'])


@router.get('/attack-surface/triage')
def attack_surface_triage(
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    vulnerabilities = db.query(VulnerabilityRecord).all()
    services = db.query(ServiceRecord).all()
    assessments = build_exposure_assessments(vulnerabilities, services)
    return {
        'count': len(assessments),
        'limit': limit,
        'offset': offset,
        'assessments': assessments[offset:offset + limit],
        'scope': 'scanner-record associations; not verified attack paths',
        'verified_attack_paths': False,
    }

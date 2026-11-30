"""Scan history: what changed between the latest scan of a target and the one before it."""
from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from redforge.database import get_db
from redforge.enterprise_security import authenticate
from redforge.evidence_models import CanonicalFindingRecord, FindingObservationRecord
from redforge.pg_models import ScanImport

router = APIRouter(prefix="/api", tags=["history"])


def _scan_findings(db: Session, sha: str):
    rows = (
        db.query(CanonicalFindingRecord)
        .join(FindingObservationRecord, FindingObservationRecord.finding_id == CanonicalFindingRecord.id)
        .filter(FindingObservationRecord.import_sha256 == sha)
        .all()
    )
    return [{"host": r.host_address, "component": r.component_key, "vulnerability": r.vulnerability_key,
             "title": r.title} for r in rows]


@router.get("/trends")
def trends(request: Request, source: str | None = Query(None, max_length=50), db: Session = Depends(get_db)):
    """Compare the newest scan with the most recent earlier scan of the same host or image."""
    authenticate(request, "viewer")
    from rfbench.trends import compare, pick_previous

    q = db.query(ScanImport)
    if source:
        q = q.filter(ScanImport.source == source)
    imports = q.order_by(ScanImport.imported_at.desc()).limit(30).all()
    scans = []
    cache = {}
    for imp in imports:
        found = _scan_findings(db, imp.sha256)
        cache[imp.sha256] = found
        scans.append({"id": imp.sha256, "when": imp.imported_at, "source": imp.source,
                      "hosts": {f["host"] for f in found}})
    latest, previous = pick_previous(scans)
    if latest is None:
        return {"available": False, "reason": "No scans have been imported yet."}
    if previous is None:
        return {"available": False, "reason": "Import a second scan of the same host or image to see what changed.",
                "latest_scan": latest["when"]}
    result = compare(cache[previous["id"]], cache[latest["id"]])
    result.update(available=True, latest_scan=latest["when"], previous_scan=previous["when"],
                  source=latest["source"])
    return result

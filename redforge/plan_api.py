"""Fix-order endpoint: reads imported findings, returns the ranked "fix these first" plan."""
import os

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from redforge.database import get_db
from redforge.enterprise_security import authenticate
from redforge.pg_models import VulnerabilityRecord

router = APIRouter(prefix="/api", tags=["fix-plan"])

_CONFIG = None


def _config():
    global _CONFIG
    if _CONFIG is None:
        from rfbench.config import Config

        _CONFIG = Config.load(intel_path=os.environ.get("REDFORGE_INTEL") or None)
    return _CONFIG


def _intel_note() -> str:
    if os.environ.get("REDFORGE_INTEL"):
        return "Exploit data loaded from your intel file (EPSS / CISA KEV / Metasploit)."
    return ("Using the small built-in SAMPLE exploit data. Load real EPSS and CISA KEV data (REDFORGE_INTEL) "
            "so 'actively exploited' findings rank higher.")


def _row(v: VulnerabilityRecord) -> dict:
    return {
        "finding_id": v.finding_id, "host_address": v.host_address, "port": v.port, "protocol": v.protocol,
        "plugin_id": v.plugin_id, "title": v.title, "severity": v.severity, "cvss_score": v.cvss_score,
        "cves": v.cves or [], "description": v.description, "solution": v.solution, "evidence": v.evidence,
    }


@router.get("/fix-plan")
def fix_plan(request: Request, top: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    authenticate(request, "viewer")
    from rfbench.dbadapter import plan_from_rows

    rows = [_row(v) for v in db.query(VulnerabilityRecord).all()]
    plan = plan_from_rows(rows, _config(), top=top)
    plan["intel_note"] = _intel_note()
    plan["intel_is_sample"] = not os.environ.get("REDFORGE_INTEL")
    return plan


@router.get("/alerts")
def threat_alerts(request: Request, limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    """Findings whose CVE is known-exploited (CISA KEV), has a public exploit, or has a high EPSS score."""
    authenticate(request, "viewer")
    from rfbench.alerts import compute_alerts

    rows = [_row(v) for v in db.query(VulnerabilityRecord).all()]
    result = compute_alerts(rows, _config())
    return {
        "summary": result["summary"],
        "alerts": result["current"][:limit],
        "intel_note": _intel_note(),
        "intel_is_sample": not os.environ.get("REDFORGE_INTEL"),
    }


@router.get("/fix-plan/export")
def fix_plan_export(request: Request, format: str = Query("csv", pattern="^(csv|jira)$"),
                    top: int = Query(20, ge=1, le=50), project: str = Query("SEC", pattern="^[A-Z][A-Z0-9_]{1,9}$"),
                    db: Session = Depends(get_db)):
    """The top fixes as a CSV (any tracker) or as Jira-style issue payloads. It only builds text; it contacts nothing."""
    authenticate(request, "viewer")
    from rfbench.dbadapter import plan_from_rows
    from rfbench.tickets import to_csv, to_jira

    rows = [_row(v) for v in db.query(VulnerabilityRecord).all()]
    plan = plan_from_rows(rows, _config(), top=top)
    if format == "jira":
        return {"project": project, "issues": to_jira(plan, project)}
    return PlainTextResponse(to_csv(plan), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=redforge-fixes.csv"})

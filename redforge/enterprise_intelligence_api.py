"""Read-only enterprise planning endpoints. No active scanning or exploitation."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from redforge.evidence_graph import analyze_paths
from redforge.remediation_dependencies import plan_remediation

router = APIRouter(prefix='/api/enterprise', tags=['enterprise-intelligence'])

class PathRequest(BaseModel):
    edges: list[dict] = Field(default_factory=list, max_length=5000)
    sources: list[str] = Field(default_factory=list, max_length=100)
    targets: list[str] = Field(default_factory=list, max_length=100)
    max_depth: int = Field(default=8, ge=1, le=20)
    max_paths: int = Field(default=100, ge=1, le=1000)

class RemediationRequest(BaseModel):
    actions: list[dict] = Field(default_factory=list, max_length=1000)
    budget_hours: float | None = Field(default=None, ge=0)

@router.post('/evidence-paths')
def evidence_paths(payload: PathRequest):
    try:
        return analyze_paths(payload.edges, payload.sources, payload.targets, payload.max_depth, payload.max_paths)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@router.post('/remediation-plan')
def remediation_plan(payload: RemediationRequest):
    try:
        return plan_remediation(payload.actions, payload.budget_hours)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

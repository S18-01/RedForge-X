"""Bounded read-only cloud inventory analysis endpoint."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from redforge.cloud_intelligence import analyze_cloud

router = APIRouter(prefix='/api/enterprise', tags=['enterprise-cloud-intelligence'])

class CloudInventoryRequest(BaseModel):
    principals: list[dict] = Field(default_factory=list, max_length=300)
    managed_policies: dict[str, dict] = Field(default_factory=dict)
    kubernetes_objects: list[dict] = Field(default_factory=list, max_length=1000)
    resources: list[dict] = Field(default_factory=list, max_length=1000)

@router.post('/cloud-inventory/analyze')
def analyze_cloud_inventory(payload: CloudInventoryRequest):
    if len(payload.managed_policies) > 500:
        raise HTTPException(status_code=422, detail='Too many managed policies')
    try:
        return analyze_cloud(payload.principals, payload.managed_policies,
                             payload.kubernetes_objects, payload.resources)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

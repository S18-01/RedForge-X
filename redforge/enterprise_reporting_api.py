"""Bounded reporting endpoints. No scanner execution or database writes."""
from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from redforge.enterprise_reporting import forecast, export_findings

router = APIRouter(prefix='/api/enterprise', tags=['Enterprise reporting'])

class ForecastRequest(BaseModel):
    initial_risk: float = Field(ge=0, le=100)
    monthly_growth: float = Field(default=0, ge=-1, le=1)
    monthly_reduction: float = Field(default=0, ge=0, le=100)
    months: int = Field(default=12, ge=1, le=60)

class ReportRequest(BaseModel):
    findings: list[dict] = Field(max_length=5000)
    format: str = 'json'

@router.post('/risk-forecast')
def risk_forecast(payload: ForecastRequest):
    try:
        return forecast(payload.initial_risk, payload.monthly_growth, payload.monthly_reduction, payload.months)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

@router.post('/report/export')
def report_export(payload: ReportRequest):
    try:
        result = export_findings(payload.findings, payload.format)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if payload.format == 'csv':
        return Response(content=result, media_type='text/csv', headers={'Content-Disposition': 'attachment; filename="redforge-findings.csv"'})
    return result

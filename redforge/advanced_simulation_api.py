"""Local analysis endpoints. No database writes or cloud credentials required."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from redforge.advanced_simulation import simulate, sensitivity, beta_calibration
from redforge.optimization import optimize

router = APIRouter(prefix='/api/enterprise', tags=['Enterprise simulation'])

class Scenario(BaseModel):
    probabilities: list[float] = Field(min_length=1, max_length=50)
    trials: int = Field(default=5000, ge=100, le=100000)
    seed: int = 42
    correlation: float = Field(default=0.35, ge=0, le=1)
    delta: float = Field(default=0.1, gt=0, le=1)

class Calibration(BaseModel):
    successes: int = Field(ge=0)
    failures: int = Field(ge=0)
    prior_alpha: float = Field(default=1, gt=0)
    prior_beta: float = Field(default=1, gt=0)
    seed: int = 42

class Optimization(BaseModel):
    actions: list[dict] = Field(max_length=20)
    budget_hours: float = Field(ge=0)

@router.post('/simulation')
def run_simulation(request: Scenario):
    try:
        return simulate(request.probabilities, request.trials, request.seed, request.correlation)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

@router.post('/sensitivity')
def run_sensitivity(request: Scenario):
    try:
        return sensitivity(request.probabilities, request.trials, request.seed, request.correlation, request.delta)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

@router.post('/calibration')
def run_calibration(request: Calibration):
    try:
        return beta_calibration(request.successes, request.failures, request.prior_alpha, request.prior_beta, seed=request.seed)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

@router.post('/optimize')
def run_optimization(request: Optimization):
    try:
        return optimize(request.actions, request.budget_hours)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

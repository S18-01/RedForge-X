# RedForge X Enterprise Phase 3

## Included
- `redforge/advanced_simulation.py`: seeded one-factor Gaussian copula path simulation, Wilson Monte Carlo interval, per-step sensitivity and optional beta-binomial calibration for independently observed comparable outcomes.
- `redforge/optimization.py`: exact dependency-constrained remediation selection for up to 20 actions, bounded by effort hours.
- `redforge/advanced_simulation_api.py`: four POST endpoints under `/api/enterprise`: `/simulation`, `/sensitivity`, `/calibration`, `/optimize`.
- `redforge/api.py`: registers Phase 3 router, preserving Phase 1 and 2 integrations.
- `tests/test_advanced_simulation.py`: 11 tests.

## Limitations
- The probabilities are assumed, not measured. Wilson intervals describe sampling error only, not parameter uncertainty.
- The copula's correlation is on latent Gaussian factors, not observed binary outcomes.
- Beta-binomial calibration must be fed actual comparable observations, never scanner scores.
- Optimization uses additive hypothetical risk-score points. Overlapping remediations may double count, and this release does not automatically infer costs or benefits from scanner records.
- Exact subset search is limited to 20 actions because computational work scales exponentially.
- These POST routes are intended for local development. There is no authentication or authorization in this release. Do not expose the API publicly.
- No frontend dashboard integration is included yet. Existing frontend remains unchanged.

## Validation
`python -m pytest -q tests/test_advanced_simulation.py`: 11 passed in a test environment. The complete project regression suite and Windows frontend build must be run on the user's machine.

## Example
`POST /api/enterprise/simulation` body: `{"probabilities":[0.6,0.5,0.4],"trials":5000,"seed":42,"correlation":0.35}`.

`POST /api/enterprise/optimize` body: `{"budget_hours":6,"actions":[{"action_id":"patch-a","effort_hours":3,"estimated_risk_reduction_points":15},{"action_id":"verify-a","effort_hours":1,"estimated_risk_reduction_points":2,"depends_on":["patch-a"]}]}`.

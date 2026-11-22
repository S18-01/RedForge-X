# RedForge X Enterprise: Phase 1

Adds two read-only APIs:

- `POST /api/enterprise/evidence-paths`: explicit observed/inferred/verified edges, provenance identifiers, bounded simple-path enumeration. Does not infer network connectivity or validate exploitability.
- `POST /api/enterprise/remediation-plan`: greedy, budget-constrained remediation schedule respecting action dependencies. Effort must be supplied; no fabricated estimates. This is a heuristic, not an exact optimization algorithm.

## Example requests

```json
{"edges":[{"source":"internet","target":"web","state":"inferred","evidence_ids":["scanner-1"]}],"sources":["internet"],"targets":["web"]}
```

```json
{"actions":[{"action_id":"verify","effort_hours":1,"estimated_risk_reduction_points":0},{"action_id":"patch","effort_hours":2,"estimated_risk_reduction_points":80,"depends_on":["verify"]}],"budget_hours":3}
```

No authentication has been added in this phase. Do not expose the API to the public internet. Further phases must add identity/cloud ingestion, auth/RBAC, durable evidence storage, calibration, benchmarks and deployment hardening.

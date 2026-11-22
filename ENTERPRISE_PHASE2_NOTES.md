# RedForge X Enterprise: Phase 2 cloud configuration intelligence

## Included

- `redforge/cloud_intelligence.py`: offline static AWS IAM, Kubernetes RBAC, and normalized exposure analysis
- `redforge/cloud_intelligence_api.py`: `POST /api/enterprise/cloud-inventory/analyze`
- `redforge/api.py`: Phase 1 API plus cloud router registration
- `tests/test_cloud_intelligence.py`: nine unit tests

## Example request

```json
{
  "principals": [{"name": "demo-role", "policies": [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}]}],
  "managed_policies": {},
  "kubernetes_objects": [],
  "resources": [{"id": "public-lb", "kind": "load-balancer", "public": true, "evidence_id": "inventory:public-lb"}]
}
```

Run the API and POST this JSON to `http://127.0.0.1:8000/api/enterprise/cloud-inventory/analyze`.

## Interpretation

- IAM wildcard actions and trust policies are **static indicators**, not computed effective permissions.
- Role assumption edges are inferred from supplied allow statements, not verified against both trust and permissions.
- Kubernetes RBAC relationships are observations of supplied binding objects. Effective access is not established.
- Public exposure comes from caller-supplied booleans. Internet reachability is not tested.
- Phase 2 adds a read-only backend endpoint; it does not yet add frontend cloud widgets or live AWS/Kubernetes collectors.
- Inputs should be exports from systems you are authorized to assess. Do not submit secrets or credentials.

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix .\frontend run build
```

## Known limits / next hardening

- Conditions, deny precedence, SCPs, permission boundaries, session policies, trust/identity policy intersection, and resource policies are not evaluated.
- Kubernetes aggregated ClusterRoles, non-resource URLs, admission policies, and group membership are not resolved.
- The normalized exposure model does not parse AWS security groups, routing tables, ACLs, or load balancer listeners.
- Analysis is stateless. No persistent cloud inventory, authorization, or audit trail is introduced in this release.

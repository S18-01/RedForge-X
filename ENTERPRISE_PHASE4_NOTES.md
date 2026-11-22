# RedForge X Enterprise Phase 4

## Included
- Enterprise Workbench UI with client-side scenario controls for correlated Monte Carlo, sensitivity, exact dependency-aware remediation optimization, and offline AWS IAM/Kubernetes inventory analysis.
- Server-side Next.js allowlisted proxy for the five enterprise operations. API keys are read from the Next.js server environment, not bundled into browser JavaScript.
- Optional API key authorization for `/api/enterprise/*`, roles `viewer`, `analyst`, and `admin`.
- In-memory audit ring buffer (last 500 enterprise requests). Admin-only audit endpoint.
- Tests for local development mode, role enforcement, denied requests, audit events, and invalid configuration.

## Security setup (optional local development)
By default the enterprise endpoints are **not authenticated**, to avoid breaking existing local development. Do not expose the default application to the internet.

Set `REDFORGE_ENTERPRISE_KEYS` in the **FastAPI process environment** to a JSON map of identity IDs to SHA-256 digests and roles, for example:

```json
{"analyst-local":{"sha256":"<sha256 hex of a long random key>","role":"analyst"},"admin-local":{"sha256":"<sha256 hex of a separate key>","role":"admin"}}
```

Set `REDFORGE_ENTERPRISE_API_KEY` in the **Next.js server environment** to the analyst key so the dashboard proxy can authenticate. Restart both servers after changing environment variables. Never commit real keys or digests.

Role policy: viewer can GET enterprise status; analyst can POST enterprise analyses; admin can GET audit. Authentication applies only to `/api/enterprise/*`; legacy routes, including scan uploads, remain unprotected. **Do not deploy publicly** until all sensitive legacy endpoints are protected, a real identity provider is used, request throttling is added, audit is persisted, and TLS/reverse-proxy controls are in place.

The Next.js proxy is not a user login: every visitor who can access the Next.js application can run enterprise analyses using its server-side key. Restrict dashboard access at the network layer in this phase. This release is a local prototype, not production authentication.

## Limitations
- Audit log is per-process, volatile, and capped at 500 events; never use it as a compliance audit trail.
- The dashboard currently displays structured JSON results, not full interactive chart visualizations.
- No calibration form or evidence-path UI yet; these APIs remain accessible separately.
- Simulated path probabilities are hypothetical; optimization benefits are additive indices that may double count overlapping findings.
- Offline cloud indicators do not establish effective AWS permissions or confirmed exploitability.

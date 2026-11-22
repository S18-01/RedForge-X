# RedForge X Enterprise Phase 5: Reporting and Optional Durable Audit

## Added
- `POST /api/enterprise/risk-forecast`: deterministic 0-100 score scenario for 1-60 months. Not a measured attack probability or validated prediction.
- `POST /api/enterprise/report/export`: exports caller-supplied findings as JSON or CSV. CSV values beginning with spreadsheet formula characters are escaped. Does not query the findings database.
- `REDFORGE_AUDIT_SQLITE`: optional local SQLite file path. If set, enterprise audit events are stored in SQLite and the audit endpoint reads the latest 500. If unset, existing in-memory behavior remains.
- Audit records contain timestamp, identity, path, and status. They do not include request bodies or API keys.

## Security limitations
- Existing API-key authentication remains optional and OFF by default. Set `REDFORGE_ENTERPRISE_KEYS` before any network exposure.
- SQLite audit is intended for single-instance local deployments. It is not PostgreSQL, tamper-proof, or suitable for multi-instance enterprise deployments.
- Only `/api/enterprise/` endpoints are protected by the existing middleware. Do not assume the whole application is secured.
- Forecast parameters and findings are supplied by the caller. This is not automatic vulnerability intelligence or an observed security trend.

## Tests
- 13 targeted tests passed locally, including 10 new reporting/audit tests and 3 prior security tests.
- Full suite could not run in isolated build workspace because `.env` (excluded from source ZIP for security) is missing. Run the full suite in your existing configured local project.

## Next hardening tasks
- PostgreSQL audit migration, identity provider integration, comprehensive authorization of all endpoints, integration and end-to-end testing, retention policy, reporting from actual stored findings.

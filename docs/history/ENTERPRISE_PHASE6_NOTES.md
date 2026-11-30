# RedForge X Enterprise Phase 6: audit storage and fail-closed enterprise authentication

## Included
- `REDFORGE_ENV=production` or `staging` now rejects unauthenticated enterprise requests if `REDFORGE_ENTERPRISE_KEYS` is missing. Local development remains unchanged.
- Optional PostgreSQL audit event storage via `REDFORGE_AUDIT_POSTGRES_URL`, taking precedence over SQLite. Audit entries include UTC timestamp, identity, path and HTTP status. Read results are capped at 500.
- Explicit schema initialization with `python -c "from redforge.enterprise_audit_pg import initialize; import os; initialize(os.environ['REDFORGE_AUDIT_POSTGRES_URL'])"`.
- Tests for fail-closed behavior, key acceptance, audit backend dispatch, and input validation.

## Important limitations
- This does **not** secure all `/api/*` routes. Only `/api/enterprise/*` is protected by existing middleware. The Next.js server-side proxy is **not user-authenticated**; do not expose it publicly or treat the shared upstream API key as per-user authorization.
- The PostgreSQL audit schema is not managed by Alembic in this release. Use the explicit initialization step and a dedicated DB account. Never commit credentials.
- PostgreSQL requires the `psycopg` package and a reachable PostgreSQL server. Test with `python -m pip install 'psycopg[binary]>=3.1'` if not already installed.
- This is not a complete production deployment or security audit. A public deployment requires an authenticated frontend gateway, application-wide authorization, secret management, rate limits, monitoring, and integration testing against a live database.
- SQLite and in-memory audit options are retained for local development. Audit persistence failure currently propagates as an error, and should be monitored.

## Verification
Run `python -m pytest -q` and `npm.cmd --prefix .\\frontend run build` in the existing environment. For a real PostgreSQL integration check, initialize the schema and then issue a test request with a configured key and inspect the audit endpoint using an admin key.

# RedForge X production security checklist

This source patch does not establish production readiness. It enforces durable PostgreSQL audit configuration for non-development environments; the deployment must still be tested.

1. Set `REDFORGE_ENV=production` on the backend and `NODE_ENV=production` on the frontend. Never expose development servers publicly.
2. Configure `REDFORGE_ENTERPRISE_KEYS` with securely generated, unique keys represented only by SHA-256 hashes and roles. Deliver plaintext keys through a secrets manager, never source control.
3. Configure `REDFORGE_AUDIT_POSTGRES_URL` using a separate PostgreSQL role with only necessary audit table permissions. Initialize the table through `redforge.enterprise_audit_pg.initialize` during a controlled migration. Do not set `REDFORGE_AUDIT_SQLITE` in production.
4. Keep PostgreSQL private; enable TLS and verify trusted certificates for database connections. Protect and back up audit data with a defined retention policy.
5. Place the API behind TLS termination, a reverse proxy or gateway with rate limiting, IP/network restrictions where applicable, and request-size limits.
6. Verify every API route, method, role, unauthorized request, and error path in a deployed staging environment. Verify security events persist across restarts and storage outages are surfaced.
7. Use an external identity provider if browser-based multi-user login, user revocation, and federated identity are required. API keys alone are not equivalent to user sessions.
8. Repeat dependency audits, Git secret scanning, release tests, and live deployment testing after configuration changes.

Note: missing or failed production audit storage intentionally prevents successful audit writes, but this may manifest as an HTTP 500 until deployment preflight and error handling are implemented. Do not expose the service until these are validated.

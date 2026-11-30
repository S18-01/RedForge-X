# RedForge X: Final validation security gate (incremental patch)

## Changes
- Application-wide API-key role enforcement in staging/production for `/api/*` routes, including legacy inventory and scan endpoints. `GET`, `HEAD`, `OPTIONS` require viewer, writes require analyst, and enterprise audit history requires admin.
- Existing development behavior for legacy routes remains unchanged. Enterprise routes continue using their existing local development policy.
- HTTP API access events are sent to the existing audit backend when authentication is active. `/health` remains public.
- Next.js enterprise proxy is disabled by default for production builds because it forwards a server-wide key without authenticating individual browser users. Set `REDFORGE_ALLOW_UNAUTHENTICATED_PROXY=local-only` **only on a trusted local machine** for demo use. Do not set this on an internet-facing deployment.

## Security boundaries and remaining validation
- This is a defensive stopgap, **not** a finished public deployment. The frontend still needs actual user authentication and session management before exposure.
- API keys identify key holders, not end users; role rules are endpoint-level, not tenant/object-level.
- Existing audit writes can fail requests when storage is unavailable. Monitor audit storage and ensure its permissions are restricted.
- PostgreSQL integration, browser E2E, penetration tests, CI scanning, deployment secrets and reverse-proxy controls still require execution in a representative environment.
- `REDFORGE_ENV=production` with no valid `REDFORGE_ENTERPRISE_KEYS` fails closed for `/api/*`.

## Local validation
```
.\\.venv\\Scripts\\python.exe -m pytest -q
npm.cmd --prefix .\\frontend run build
```

# RedForge X security review (source snapshot)

## Findings and patch

1. **High: public scanner rewrite.** `frontend/next.config.ts` rewrote `/api/scans/*` to the local backend without browser identity. The patch limits that rewrite to `NODE_ENV=development`. A public scanner UI requires a separate authenticated proxy.
2. **High: production enterprise proxy override.** The previous `REDFORGE_ALLOW_UNAUTHENTICATED_PROXY=local-only` override could bypass the production restriction. The patch removes that override and blocks this unauthenticated proxy whenever `NODE_ENV=production` or `REDFORGE_ENV` is not `development`.
3. **Medium: release script referenced a missing static review.** The committed snapshot includes `scripts/run_release_checks.ps1` but no `scripts/release_security_review.py`. This patch adds the script so the release runner can execute it.
4. **Low: local generated test artifacts.** Added ignore patterns for Playwright reports, traces, and backups.

## Existing safeguards
- PostgreSQL Compose binds port 5433 to 127.0.0.1.
- Backend `/api/*` authorization middleware calls `authorize_api_request`; in non-development, API key config is required.
- Enterprise proxy uses an allowlist and bounds JSON payload length.

## Not verified / before public exposure
- No live deployed environment, reverse proxy, TLS, IAM, rate limits, identity provider, database access permissions, secret history, or dependency CVE scan was tested.
- Source snapshot review cannot establish that secrets were never committed in Git history. Run a history-aware secret scanner such as Gitleaks before making repository public.
- Never set `REDFORGE_ENV=development` on a publicly accessible API. Never expose the Next.js development server publicly.
- Browser E2E uses mocked API responses and does not prove authentication security.
- No Dockerfile for API/frontend was found in the source snapshot; Compose only runs PostgreSQL. Container runtime hardening cannot be certified.
- The `/health/database` endpoint is outside `/api/*`; consider protecting operational health details at the ingress.

## Apply
Extract this ZIP over the project root, review `git diff`, then run `powershell -ExecutionPolicy Bypass -File .\scripts\run_release_checks.ps1`. Only commit after checks pass. Keep repository private until the remaining checks are complete.

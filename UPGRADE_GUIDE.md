# RedForge X integrated source upgrade

## What is included
- A responsive Mission Control workspace integrated above the existing attack graph selector. It uses the existing **synthetic** demo graph; no new scanner claims or network operations.
- Interactive search, severity filters, finding selection, linked graph evidence, and an explicitly illustrative severity-weight heuristic.
- Existing React Flow attack graph, simulations, remediation tools, scanner workbenches, and API routes remain in place.
- GitHub Actions checks for Python tests, lint/static security checks, and Next.js build.
- Scenario/rule packaging regression tests.

## IMPORTANT: working Docker setup
The source ZIP provided for this upgrade did **not** include the `local-docker/` directory. Keep the `local-docker/` directory from your **currently working** `redforge-x-starter` checkout. Do not replace your working checkout wholesale or copy `.env`/API key files into a ZIP. This package includes the `data/sample/attack_scenario.json` and `rules/attack_rules.yaml` dependencies used by the demo graph.

## Safe local integration (Windows PowerShell)
1. Back up your working checkout, excluding credentials from any shared archive.
2. Extract this ZIP to a **separate** folder, not on top of your running project.
3. Copy only `frontend/src/app/MissionControl.tsx`, the `page.tsx` and `globals.css` changes, `.github/workflows/security-ci.yml`, and the new test into the working checkout after reviewing diffs. Or run this ZIP as a separate development checkout using your own existing backend environment.
4. For standalone local development, start backend from repo root: `python -m uvicorn redforge.api:app --host 127.0.0.1 --port 8000`. Start frontend: `npm --prefix frontend ci` then `npm --prefix frontend run dev -- --port 3002`.
5. Validate: `python -m pytest -q`; `npm --prefix frontend run lint`; `npm --prefix frontend run build`.
6. Existing local Docker Compose setup may require environment-specific authentication and mounts. This ZIP does not contain or overwrite it.

## Verification limits
CI checks must pass on GitHub before a release claim. The severity weight is a display heuristic, not CVSS or exploit probability. Rate limiting still needs load testing with a suitable isolated test environment. Deployment to production has not been performed.

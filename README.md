# RedForge X

**Evidence-driven vulnerability intelligence, attack-surface triage, and remediation planning**

RedForge X is a full-stack cybersecurity portfolio project that brings scanner findings into a unified workflow: ingest reports, correlate vulnerabilities, explore attack graphs, prioritize findings, and compare **modeled** remediation outcomes. It is designed for authorized lab and demonstration data, not as a replacement for a validated penetration test or production risk assessment.

## Dashboard preview

![RedForge X Remediation Intelligence dashboard](docs/remediation-intelligence.png)

The Remediation Intelligence view groups scanner assessments into ranked actions and displays affected findings, highest risk score, and hypothetical risk-score points addressed.

## Features

| Area | Capabilities |
| --- | --- |
| Scanner ingestion | Nmap, Nessus, Nuclei, and Trivy report processing |
| Vulnerability intelligence | Canonical findings, scanner correlation, evidence/confidence indicators, severity filtering, risk scoring, and CSV export |
| Asset visibility | Host intelligence, services, vulnerability counts, and attack graph visualization |
| Attack-path modeling | Demonstration attack graphs, seeded Monte Carlo scenarios, independent and correlated probability models |
| Network security | Synthetic network zones, reachability, modeled firewall rules, and network remediation impact |
| Attack-surface triage | Scanner-based service/host associations, risk ranking, recommendations, and explicit verification limitations |
| Remediation intelligence | Ranked actions grouped by host and scanner guidance, affected findings, hypothetical score-point estimates, search, pagination, and CSV export |

## Architecture

```mermaid
flowchart LR
    A[Authorized scan reports] --> B[Python ingestion and normalization]
    B --> C[(PostgreSQL)]
    C --> D[FastAPI intelligence endpoints]
    D --> E[Next.js dashboard]
    D --> F[Risk and remediation modeling]
    F --> E
```

**Technology:** Python, FastAPI, SQLAlchemy, PostgreSQL, Docker, Next.js 16, React, TypeScript, Tailwind CSS, and React Flow.

## Run locally

The project was developed and verified on Windows using PowerShell. Use your existing local `.env` and Docker Compose database configuration; do not commit credentials.

1. Start the PostgreSQL container using your existing Compose setup and ensure the database is healthy.
2. Activate your Python environment and install the project's backend dependencies, including those needed by FastAPI and SQLAlchemy in your environment.
3. Start the backend from the repository root:

   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn redforge.api:app --host 127.0.0.1 --port 8000
   ```

4. In another terminal, start the frontend:

   ```powershell
   npm.cmd --prefix .\frontend install
   npm.cmd --prefix .\frontend run dev -- --port 3002
   ```

5. Visit `http://localhost:3002`. The backend API is available at `http://127.0.0.1:8000`; interactive API documentation is typically at `/docs`.

The dashboard requires the backend and its configured database for live scanner findings. Demo scenarios are synthetic.

## Verification

Run from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix .\frontend run build
```

**Verified locally on November 22, 2026:** 71 Python tests passed; Next.js production compilation, TypeScript checks, and prerender build completed successfully. The Remediation Intelligence API responded and the dashboard section was visually verified. Search and CSV export controls were visible but not individually exercised in that verification.

## Important modeling limitations

- Risk scores and summed risk-score points are **triage indices**, not exploit probabilities, monetary loss, or empirically measured risk reduction.
- Monte Carlo, firewall, network, and what-if outcomes use synthetic assumptions and illustrative topology; they do not demonstrate real-world exploit success.
- Scanner associations do **not** establish verified reachability, exploitability, or a confirmed attack path.
- Grouping many findings under one scanner recommendation does **not** mean one patch will resolve every finding.
- Simulation and remediation planning are read-only; they do not patch hosts or change firewall rules.

## Representative API routes

- `GET /health`
- `GET /api/vulnerabilities`
- `GET /api/host-intelligence`
- `GET /api/attack-graph`
- `GET /api/demo-simulation`
- `GET /api/network-simulation`
- `GET /api/remediation/what-if`
- `GET /api/attack-surface/triage`
- `GET /api/remediation/intelligence`

## Portfolio summary

**RedForge X | Python, FastAPI, PostgreSQL, Next.js, TypeScript, Docker**

- Built a full-stack vulnerability intelligence dashboard integrating Nmap, Nessus, Nuclei, and Trivy findings with correlation, risk-based triage, and interactive attack graph visualization.
- Developed a read-only remediation planning workflow that groups scanner findings into ranked actions and models hypothetical risk-score reductions, with explicit evidence and exploitability limitations.
- Implemented synthetic Monte Carlo and network segmentation simulations; validated the backend with 71 passing automated tests and a successful Next.js production build.

## Responsible use

Only ingest scan reports and evaluate systems you are authorized to assess. Do not commit `.env`, database credentials, or sensitive scanner reports.


## November 2026 source upgrade

See [UPGRADE_GUIDE.md](UPGRADE_GUIDE.md) for the integrated Mission Control UI, CI checks, limitations, and safe integration with the separate working Docker setup.


## Fix-order plan (engine + API + dashboard)

Upload scans and RedForge X tells you which fixes to do first, in plain English, with the work grouped so one package upgrade counts once.

```
scanner file --> POST /api/scans/{nessus|nuclei|trivy} --> PostgreSQL --> GET /api/fix-plan --> "Fix these first" on the dashboard
```

Real run on a lab target (DVWA container, scanned with Trivy and Nuclei, both of which I own):

| Step | Result |
|---|---|
| Trivy image scan, imported through the API | ~1,000 findings in under 10 seconds |
| Nuclei scan of the running container | 20 findings, including network-level (non-HTTP) checks |
| `GET /api/fix-plan` | findings merged into a short ranked list of fixes with why, steps and how to verify |

`rfbench/` is the engine (pure Python plus PyYAML). It ranks fixes by risk removed per hour of work, merges the same CVE seen by different tools, and also offers `rfbench weekly` (ticket-ready fix list), `rfbench pr-comment` (risk change on pull requests) and attack-path simulation with a hash-chained evidence ledger.

```powershell
.\.venv313\Scripts\python.exe -m rfbench demo
.\.venv313\Scripts\python.exe -m pytest -q
```

Run the API and dashboard:

```powershell
.\.venv313\Scripts\python.exe -m uvicorn redforge.api:app --port 8000
cd frontend; npm run dev
```

Settings that matter:

| Variable | Purpose |
|---|---|
| `REDFORGE_ENTERPRISE_KEYS` | JSON of API keys (SHA-256 hashed) with roles viewer / analyst / admin. Uploads need analyst, the plan needs viewer. Unset only in local development. |
| `REDFORGE_UPLOAD_LIMIT` | Uploads per minute per client (default 20, 0 turns it off) |
| `REDFORGE_API_KEY` | Dashboard server key for reading the plan when keys are enabled (server side only) |
| `NEXT_PUBLIC_REDFORGE_API_URL` | API address for the dashboard (default `http://127.0.0.1:8000`) |
| `REDFORGE_INTEL` | Path to an intel CSV built from real EPSS / CISA KEV / Metasploit lists (`python -m rfbench intel import --epss epss.csv --kev kev.csv -o intel.csv`). Without it the plan uses a tiny sample file and says so. |
| `REDFORGE_DATABASE` | Database name (default `redforge`; tests use `redforge_test`) |

Tests use their own database so they never touch your data. Create it once with `.\scripts\setup_test_db.ps1`.

The PR comment workflow is in `examples/github-action/redforge-pr-risk.yml`. Copy it to `.github/workflows/` to use it.

Limits, stated plainly: the fix plan ranks findings using CVSS, known-exploitation data, confidence and exposure. It does not know your network, so it cannot see attack paths in this mode. Effort numbers are estimates. The dashboard sections for mission control, attack graph and Monte Carlo use built-in demo data. The Trivy and Nuclei parsers are tested on one lab target; more real-world reports will find more edge cases. See `RFBENCH_NOTES.md`.

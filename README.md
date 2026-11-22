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

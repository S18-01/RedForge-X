# RedForge X

**Scanner output in, a short "fix these first" list out, with alerts for threats that are being exploited and safe, verified auto-fixes.**

**Live site:** https://redforge-x.vercel.app (opens instantly). The dashboard, threat alerts, a 3D fix plan, findings, attack paths and Monte Carlo simulations on the bundled sample scans, plus the step-by-step triage engine.

**Full-stack demo (read-only):** https://redforge-x-web.onrender.com/?tab=overview, the same app running on FastAPI, PostgreSQL and Next.js. It sleeps when idle, so the first load can take about a minute.

Most scanners hand you thousands of findings. RedForge X turns them into the few things worth doing today, says why in plain English, warns you when a finding is on CISA's known-exploited list, and can apply the safe fixes for you.

```
Trivy / Nuclei / Nessus / Nmap  ->  PostgreSQL  ->  ranked fixes  ->  threat alerts  ->  safe auto-fix + rescan
```

## Try it in one command

You need Docker. Nothing else.

```powershell
docker compose -f compose.demo.yaml up --build
```

When it has started, open `http://127.0.0.1:13000` in your browser. This address points to your own computer, so it only works after you run the command above, and it can't be opened from GitHub. The demo loads small bundled sample scans into its own throw-away database. Stop and wipe it with `docker compose -f compose.demo.yaml down -v`.

## What it does

| Question a team asks | Where RedForge X answers it |
|---|---|
| What do I fix first? | **Overview** and **Fix plan**: findings are grouped into fixes (one package upgrade counts once) and ranked by risk removed per hour of work, with steps and how to verify. |
| Is anything being exploited right now? | **Threat alerts**: findings whose CVE is on the CISA KEV list, has a public Metasploit module, or has a high EPSS score, each linked to the fix that removes it. |
| How do I hear about new threats? | `scripts/daily_alerts.py` refreshes KEV and EPSS data and posts only *new* threats to Slack, Teams or any webhook. |
| Can it just fix it? | `scripts/auto_fix.py` applies **safe** fixes and explains the risky ones (below). |
| How do I see it? | A sidebar dashboard with a risk-vs-hours chart, 3D risk towers and a 3D fix map. |

Screenshots (save yours with `node frontend/scripts/capture-screenshots.mjs`):

| Overview | Threat alerts |
|---|---|
| ![Overview](docs/images/overview.png) | ![Threat alerts](docs/images/threat-alerts.png) |
| **Fix plan** | **3D fix map** |
| ![Fix plan](docs/images/fix-plan.png) | ![Fix map](docs/images/fix-map-3d.png) |

The full walk-through with the measured numbers is in [docs/DEMO.md](docs/DEMO.md).

More:
- **What changed since the last scan:** `GET /api/trends` compares the newest scan of a host or image with the one before it (new, fixed, unchanged).
- **Tickets:** `GET /api/fix-plan/export?format=csv` (any tracker) or `format=jira` (issue payloads; nothing is sent anywhere).
- **Create the tickets:** `python scripts/push_tickets.py github --repo OWNER/REPO` previews the top fixes as GitHub Issues; add `--send` to create them (or use `jira`). Fixes already sent are remembered, so repeat runs do not duplicate.
- **Access control:** API keys with viewer, analyst and admin roles. See [docs/ACCESS.md](docs/ACCESS.md).
- **Scale check:** `python scripts/scale_test.py` times the engine on synthetic data (50,000 findings in about 1.6 s).

## Auto-fix: safe by design

```powershell
python scripts\auto_fix.py                                    # which fixes are automatic, which need a person
python scripts\auto_fix.py --apply --fix "<fix id>"           # build a patched copy of the image and rescan it
python scripts\auto_fix.py --apply --deploy --fix "<fix id>" --container NAME --health-url http://127.0.0.1:8081/
```

- A fix is **automatic** only if it is a package upgrade, a fixed version already exists, it stays in the same major version, and it is not a core system library. Everything else (no fix released yet, major-version jumps, libc and systemd, config or code changes) is **guided**: you get the reason, the steps and how to verify, and nothing is run.
- Applying builds a **patched copy** (`<image>:redforge-patched`) and rescans it with Trivy. Your original image is not touched.
- `--deploy` is a separate, confirmed step for one container you own. It keeps the old container stopped as a backup, copies ports, environment, volumes and network, waits for a health check, and **rolls back automatically** if the new container is unhealthy.
- On end-of-life bases (for example Debian 9) the old package archive has expired signing keys, so packages are installed without a signature check. The tool says so in its result. Use that for labs, not production.

Verified on a lab container: libxml2 upgraded in `vulnerables/web-dvwa`, rescan clean, and the running container reported the new package version after the swap.

## Real numbers from the lab run

Trivy image scan of a DVWA container plus a Nuclei scan, both of targets I own: **1,029 findings grouped into 110 fixes**; **30 active threats, 6 on the CISA known-exploited list**; **42 of the 110 fixes eligible for automatic handling**, 68 need a person. The top fix (one package-set upgrade) covers 385 findings.

## Architecture

```mermaid
flowchart LR
    A[Scanner reports] --> B[FastAPI import and normalisation]
    B --> C[(PostgreSQL)]
    C --> D[rfbench engine: merge, rank, alerts, auto-fix classifier]
    D --> E[Next.js dashboard]
    D --> F[daily_alerts.py -> Slack / Teams]
    D --> G[auto_fix.py -> patched image -> rescan -> optional deploy]
```

`rfbench/` is the engine (pure Python plus PyYAML): risk = CVSS x exploit maturity x confidence x exposure, same CVE across tools merged, fixes grouped. **Technology:** Python, FastAPI, SQLAlchemy, PostgreSQL, Docker, Next.js 16, React, TypeScript, Tailwind, three.js.

## Alerts to Slack or Teams

```powershell
.\scripts\schedule_daily_alerts.ps1          # asks for the webhook, sends a test, schedules 09:00 daily
```

The first run records today's state without notifying. After that only threats that are new (newly on the KEV list, a new public exploit, or an EPSS jump of 0.2 or more) are sent. The webhook is stored as a per-user environment variable, never in the repo.

## Run it against your own data (local development)

Windows and PowerShell are what this was built on.

```powershell
docker compose up -d postgres                       # uses your local .env (POSTGRES_PASSWORD)
python -m pip install -e .
python -m alembic upgrade head
python -m uvicorn redforge.api:app --port 8000
cd frontend; npm install; npm run dev
```

Upload Trivy (`.json`), Nuclei (`.jsonl`) or Nessus (`.nessus`) reports from the **Findings** tab, or `POST /api/scans/{trivy|nuclei|nessus}`.

| Variable | Purpose |
|---|---|
| `REDFORGE_INTEL` | Path to an intel CSV built from real EPSS and CISA KEV data (`python scripts/daily_alerts.py` builds `intel.csv` for you). Without it a tiny sample file is used and the dashboard says so. |
| `REDFORGE_ENTERPRISE_KEYS` | JSON of hashed API keys with roles viewer / analyst / admin. Leave unset only in local development. |
| `REDFORGE_API_KEY` | Server-side key the dashboard uses to read the API when keys are enabled. |
| `REDFORGE_UPLOAD_LIMIT` | Uploads per minute per client (default 20). |
| `REDFORGE_ALERT_WEBHOOK` | Slack / Teams / webhook URL for daily alerts. |
| `NEXT_PUBLIC_REDFORGE_API_URL` | API address for the dashboard (default `http://127.0.0.1:8000`). |

## Tests

```powershell
python -m pytest -q                                 # backend (needs the test database: .\scripts\setup_test_db.ps1)
cd tests\rfbench; python -m unittest test_alerts test_remediate
npm --prefix frontend run lint; npm --prefix frontend run build
```

GitHub Actions runs the backend tests against Postgres 17, bandit, and the frontend lint and build on every pull request.

## Limits, stated plainly

- Risk scores are **triage indices**, not exploit probabilities or measured loss. Effort hours are rough estimates.
- The fix plan does not know your network, so it cannot show real attack paths. The Simulations and Workbench sections use built-in **demo data** and say so.
- Alerts are only as good as the EPSS and KEV data loaded. Without real data the plan falls back to CVSS, confidence and exposure.
- Parsers were tested on one lab target; more real-world reports will find more edge cases.
- Auto-fix handles container-image package upgrades only. It never changes a running system unless you pass `--deploy` and confirm.
- RedForge X is early-stage and is not a certified security product. See [docs/COMPARISON.md](docs/COMPARISON.md) for how it compares with DefectDojo, Faraday and Dradis.

## Responsible use

Only scan and change systems you own or are authorized to test. Do not commit `.env`, credentials, scanner reports or `fix_report.json`.

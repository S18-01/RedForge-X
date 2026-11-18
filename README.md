# RedForge X

Evidence-calibrated attack path prioritization, under development.

## Day 1 functionality

- Typed host, service, finding and evidence models
- Offline Nmap XML parser
- SQLite asset and service inventory
- Content-hash deduplication for repeated imports
- CLI and unit tests

The bundled XML is **synthetic**, not a real vulnerability assessment. The example address `192.0.2.10` belongs to a documentation-only range.

## Windows PowerShell quickstart

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
redforge ingest --nmap data/sample/nmap.xml
redforge summary
pytest -q
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"` and `.\.venv\Scripts\redforge.exe` directly.

## Current limitations

No Nessus parser, attack graph, simulation, risk ranking, or active scans yet. This starter intentionally imports **offline** XML only. Active testing must be restricted to explicitly authorized environments.

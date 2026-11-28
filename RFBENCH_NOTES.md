# rfbench integration notes

## What was added
- `rfbench/`: new package (engine, fix planner, verification, ledger, startup tools). Named `rfbench` so it cannot collide with `redforge`.
- `tests/rfbench/`: 77 tests.
- `benchmarks/scenarios/`: three hand-keyed test networks used by the engine's own tests (and by its `bench` ablation command).
- `scripts/rfbench_make_sample_data.py`: regenerates those scenarios.
- `pyproject.toml`: added `pyyaml`, the `rfbench` console script and the package list entry.
- `.github/workflows/security-ci.yml`: compile and bandit now include `rfbench`.

## Verified and not verified
- Verified here: all 77 `tests/rfbench` tests pass; 70 of your existing tests that need no FastAPI/SQLAlchemy still pass.
- Not verified: your other 16 test modules (need fastapi and sqlalchemy), the Next.js build, Docker, bandit, the GitHub Action.

## Next steps
1. Connect the engine to the FastAPI app and the dashboard.
2. Compare `rfbench`'s Trivy/Nuclei parsers with your own on real scan files.
3. Lab calibration (`rfbench calibrate`) against real attack trials.

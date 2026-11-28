"""Loads the bundled sample scans into a fresh demo stack so the dashboard opens with data.

Used by compose.demo.yaml. Safe to re-run: it does nothing if findings already exist.
"""
import os
import sys
import time
from pathlib import Path

import httpx

API = os.environ.get("API_URL", "http://api:8000").rstrip("/")
SAMPLES = Path(os.environ.get("SAMPLE_DIR", "/app/data/sample"))
UPLOADS = [("trivy", "trivy.json"), ("nuclei", "nuclei.jsonl"), ("nessus", "nessus.nessus")]


def main() -> int:
    for _ in range(60):
        try:
            if httpx.get(f"{API}/health", timeout=5).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(2)
    else:
        print("API did not become ready")
        return 1
    existing = httpx.get(f"{API}/api/vulnerabilities", timeout=30).json().get("count", 0)
    if existing:
        print(f"{existing} findings already loaded; skipping")
        return 0
    for scanner, name in UPLOADS:
        path = SAMPLES / name
        if not path.exists():
            print(f"missing sample {path}")
            continue
        with path.open("rb") as handle:
            r = httpx.post(f"{API}/api/scans/{scanner}", files={"file": (name, handle)}, timeout=120)
        print(f"{scanner}: HTTP {r.status_code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

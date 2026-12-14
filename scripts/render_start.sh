#!/bin/sh
# Start-up for the public demo on Render: create tables, load the bundled sample scans in the background
# (skipped if already loaded), then serve the API on the port Render gives us.
set -e
PORT="${PORT:-10000}"
alembic upgrade head
(API_URL="http://127.0.0.1:${PORT}" python scripts/seed_demo.py &)
exec uvicorn redforge.api:app --host 0.0.0.0 --port "${PORT}"

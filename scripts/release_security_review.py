"""Fail-closed static checks for RedForge X local release preparation."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
checks = {
    "Enterprise proxy blocked in production": ('frontend/src/app/api/enterprise/[operation]/route.ts', 'process.env.NODE_ENV === "production" || process.env.REDFORGE_ENV !== "development"'),
    "Scanner rewrite restricted to development": ('frontend/next.config.ts', 'process.env.NODE_ENV !== "development"'),
    "Backend authorization middleware installed": ('redforge/api.py', "@app.middleware('http')"),
    "Backend API authorization invoked": ('redforge/api.py', 'authorize_api_request(request)'),
    "Postgres bound to loopback": ('compose.yaml', '127.0.0.1:5433:5432'),
    "Database password sourced from environment": ('compose.yaml', 'POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?'),
    "Environment files ignored": ('.gitignore', '.env'),
}
failed = []
for label, (path, fragment) in checks.items():
    file = ROOT / path
    good = file.is_file() and fragment in file.read_text(encoding='utf-8-sig')
    print(f"{'PASS' if good else 'FAIL'}: {label}")
    if not good: failed.append(label)
# This is a static policy check, not a live penetration test.
if failed:
    sys.exit(1)
print('Static security checks passed. Public deployment and identity provider remain unverified.')

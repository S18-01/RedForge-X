"""Run consolidated validation from project root: python scripts/validate_enterprise.py.

Uses the current local Docker Compose PostgreSQL container. No credentials are
printed, and no existing application findings are modified.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)


def run(label, command):
    print(f'\n=== {label} ===', flush=True)
    result = subprocess.run(command, check=False)
    if result.returncode:
        raise SystemExit(f'FAILED: {label} (exit {result.returncode})')


def pg_sql(sql):
    run('PostgreSQL check', ['docker', 'compose', 'exec', '-T', 'postgres',
         'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'redforge', '-d', 'redforge', '-c', sql])


def local_password():
    if os.getenv('POSTGRES_PASSWORD'):
        return os.environ['POSTGRES_PASSWORD']
    env_file = ROOT / '.env'
    if not env_file.exists():
        return None
    for line in env_file.read_text(encoding='utf-8-sig').splitlines():
        line = line.strip()
        if line.startswith('POSTGRES_PASSWORD='):
            value = line.split('=', 1)[1].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            return value
    return None


def audit_roundtrip():
    print('\n=== Python PostgreSQL audit round-trip ===', flush=True)
    password = local_password()
    url = os.getenv('REDFORGE_AUDIT_POSTGRES_URL')
    if not url and password:
        url = f'postgresql+psycopg://redforge:{quote(password, safe="")}@127.0.0.1:5433/redforge'
    if not url:
        raise SystemExit('FAILED: audit round-trip needs REDFORGE_AUDIT_POSTGRES_URL or POSTGRES_PASSWORD in .env')
    from datetime import datetime, timezone
    from uuid import uuid4
    from redforge.enterprise_audit_pg import append, recent
    marker = 'redforge-validation-' + uuid4().hex
    append(url, {'timestamp': datetime.now(timezone.utc), 'identity': marker,
                 'path': '/api/validation', 'status': 200})
    rows = recent(url, 500)
    if not any(row['identity'] == marker and row['status'] == 200 for row in rows):
        raise SystemExit('FAILED: inserted event not found via Python recent()')
    print('PASS: Python append() and recent() across independent connections', flush=True)


def main():
    run('Docker Compose health', ['docker', 'compose', 'ps'])
    pg_sql("SELECT current_database(), current_user")
    pg_sql("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='enterprise_audit' ORDER BY ordinal_position")
    pg_sql("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='enterprise_audit') THEN RAISE EXCEPTION 'enterprise_audit missing'; END IF; END $$;")
    audit_roundtrip()
    run('Full Python regression suite', [sys.executable, '-m', 'pytest', '-q'])
    run('Frontend lint', ['npm.cmd' if os.name == 'nt' else 'npm', '--prefix', 'frontend', 'run', 'lint'])
    run('Frontend production build', ['npm.cmd' if os.name == 'nt' else 'npm', '--prefix', 'frontend', 'run', 'build'])
    print('\nALL EXECUTED CHECKS PASSED', flush=True)
    print('Browser E2E, external identity provider and public deployment review remain UNVERIFIED.')


if __name__ == '__main__':
    main()

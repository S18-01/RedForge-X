# RedForge X enterprise validation package

This additive package does not change production routes or database migrations.

Run from the project root:

```powershell
.\.venv\Scripts\python.exe .\scripts\validate_enterprise.py
```

It checks Docker connectivity, audit table presence, a real Python `append()`/`recent()` PostgreSQL round-trip, all Python tests (including real FastAPI application authorization tests), frontend lint and frontend production build. It inserts **one uniquely marked audit test event**. It does not delete or change existing scanner records. A password from `.env` is used locally but not printed. `psycopg` must be installed in the virtual environment; if absent: `python -m pip install "psycopg[binary]"`.

**Limits:** This is not a browser end-to-end test, penetration test, identity-provider integration, or a public deployment approval. A working build does not prove browser login or production readiness. The Next.js enterprise proxy is deliberately disabled by default in production. Audit writes currently occur synchronously in HTTP middleware and a database failure can interrupt requests. Use a dedicated least-privilege database account and TLS for remote PostgreSQL. Never publish `.env` or credentials.

# Access control

By default (development) the API is open, which is fine on your own computer. Anywhere else, turn on keys.

1. Create a key for the dashboard and one per person: `python scripts/make_api_key.py alice admin`.
2. Set `REDFORGE_ENTERPRISE_KEYS` on the API (several people: one JSON object with several entries) and `REDFORGE_ENV=production`.
3. Give the dashboard server its key in `REDFORGE_API_KEY`. Anyone calling the API sends `x-redforge-api-key: <key>`.

Roles: **viewer** can read the plan, alerts and history; **analyst** and **admin** can do more (uploads need analyst or higher).
Requests are written to an audit log; outside development this must be PostgreSQL (`REDFORGE_AUDIT_POSTGRES_URL`).

What this is not: it is key-based access for the API, not a login page with user accounts, passwords or single sign-on.
The dashboard itself does not ask people to sign in; it should sit behind your company's VPN or reverse proxy.

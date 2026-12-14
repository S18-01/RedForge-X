# Put the demo online (Render)

This publishes a **read-only demo with the bundled sample scans**. Uploads are blocked, and no lab data is involved.

1. Create a free account at render.com and sign in with GitHub. Allow it to see the `RedForge-X` repository.
2. Choose **New, then Blueprint**, pick this repository and branch `master`, and select **Apply**. Render reads `render.yaml` and creates the database, the API and the dashboard.
3. Wait for both services to show **Live** (the first build takes several minutes). The API loads the sample scans in the first minute after it starts.
4. Open the dashboard address, `https://redforge-x-web.onrender.com`.

If Render says a service name is already taken, rename it in `render.yaml` and update the two addresses that contain the names (`REDFORGE_CORS_ORIGINS` and `NEXT_PUBLIC_REDFORGE_API_URL`), then commit and apply again.

**Free-plan limits:** a service that has been idle sleeps and takes about a minute to wake on the next visit. A free database expires after about 30 days. The demo uses a small sample of exploit data, so the alerts look thin.

**Why it is safe to be public:** `REDFORGE_READ_ONLY=1` makes the API refuse any change from outside the server. Only the server itself can load the sample data at start-up.

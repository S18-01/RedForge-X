import { NextRequest, NextResponse } from "next/server";

// Fixed allowlist prevents arbitrary URL proxying. Server-side key never reaches browser.
const allowed = new Set(["simulation", "sensitivity", "calibration", "optimize", "cloud-inventory"]);

export async function POST(request: NextRequest, context: { params: Promise<{ operation: string }> }) {
  const { operation } = await context.params;
  // This proxy has no browser-user identity. Disable it outside local development.
  if (process.env.NODE_ENV === "production" || process.env.REDFORGE_ENV !== "development") {
    return NextResponse.json({ detail: "Enterprise proxy requires an authenticated gateway" }, { status: 503 });
  }
  if (!allowed.has(operation)) return NextResponse.json({ detail: "Unknown operation" }, { status: 404 });
  // This local-only proxy must not be used as a public authentication boundary.
  const raw = await request.text();
  if (raw.length > 200_000) return NextResponse.json({ detail: "Payload too large" }, { status: 413 });
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return NextResponse.json({ detail: "Invalid JSON" }, { status: 400 }); }
  const path = operation === "cloud-inventory" ? "cloud-inventory/analyze" : operation;
  const backend = process.env.REDFORGE_API_URL ?? "http://127.0.0.1:8000";
  // Set this variable in the Next.js server process when backend keys are enabled.
  const key = process.env.REDFORGE_ENTERPRISE_API_KEY;
  try {
    const response = await fetch(`${backend}/api/enterprise/${path}`, {
      method: "POST", cache: "no-store", headers: {
        "content-type": "application/json", ...(key ? { "x-redforge-api-key": key } : {}),
      }, body: JSON.stringify(body), signal: AbortSignal.timeout(30000),
    });
    const result: unknown = await response.json();
    return NextResponse.json(result, { status: response.status, headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ detail: "Enterprise API unavailable" }, { status: 502 });
  }
}

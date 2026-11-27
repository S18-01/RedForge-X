// One place for the backend address. Set NEXT_PUBLIC_REDFORGE_API_URL when the API is not on this machine.
export const API_BASE =
  process.env.NEXT_PUBLIC_REDFORGE_API_URL ?? "http://127.0.0.1:8000";

// Server-side only: never sent to the browser (no NEXT_PUBLIC_ prefix).
export function serverAuthHeaders(): Record<string, string> {
  const key = process.env.REDFORGE_API_KEY;
  return key ? { "x-redforge-api-key": key } : {};
}

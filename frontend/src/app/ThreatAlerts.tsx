export type AlertItem = {
  cve: string;
  severity: string;
  reasons: string[];
  epss: number;
  kev: boolean;
  msf: boolean;
  finding_count: number;
  assets: string[];
  fix: { rank: number; title: string } | null;
};

export type AlertData = {
  summary: {
    active_threats: number;
    known_exploited: number;
    cves_checked: number;
    new_since_last_run: number;
  };
  alerts: AlertItem[];
  intel_note?: string;
  intel_is_sample?: boolean;
};

function Stat({ label, value, accent }: { label: string; value: number; accent?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
      <p className="text-xs text-slate-400">{label}</p>
      <p className={`mt-2 text-2xl font-semibold tabular-nums ${accent ?? ""}`}>{value.toLocaleString()}</p>
    </div>
  );
}

export default function ThreatAlerts({ data }: { data: AlertData | null }) {
  if (data === null) {
    return (
      <section className="rounded-xl border border-amber-700 bg-amber-950 p-6 text-sm text-amber-200">
        Threat alerts could not be loaded. Check that the API is running and, if it needs one, that an
        API key is set for this dashboard.
      </section>
    );
  }

  const { summary, alerts } = data;

  return (
    <>
      <section className="grid grid-cols-2 gap-3 md:grid-cols-3">
        <Stat label="Active threats against your findings" value={summary.active_threats} />
        <Stat label="Known to be exploited right now" value={summary.known_exploited} accent="text-red-400" />
        <Stat label="CVEs checked" value={summary.cves_checked} />
      </section>

      {data.intel_is_sample && (
        <p className="rounded-lg border border-amber-700/60 bg-amber-950/60 p-3 text-sm text-amber-200">
          {data.intel_note}
        </p>
      )}

      {alerts.length === 0 ? (
        <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400">
          No active threats. None of the {summary.cves_checked.toLocaleString()} CVEs in your findings
          are known to be exploited or likely to be soon.
        </section>
      ) : (
        <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900">
          <ul className="divide-y divide-slate-800">
            {alerts.slice(0, 8).map((alert) => (
              <li key={alert.cve} className="grid gap-3 px-4 py-2.5 md:grid-cols-[10rem_minmax(0,1fr)]">
                <div className="space-y-1">
                  <span
                    className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ring-1 ${
                      alert.kev || alert.msf
                        ? "bg-red-500/15 text-red-300 ring-red-500/40"
                        : "bg-amber-500/15 text-amber-200 ring-amber-500/40"
                    }`}
                  >
                    {alert.kev ? "KNOWN EXPLOITED" : alert.msf ? "PUBLIC EXPLOIT" : `EPSS ${Math.round(alert.epss * 100)}%`}
                  </span>
                  <p>
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(alert.cve)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-sm font-medium text-blue-300 underline-offset-2 hover:underline"
                    >
                      {alert.cve}
                    </a>
                  </p>
                </div>
                <div className="min-w-0 space-y-1.5 text-sm">
                  <p className="text-slate-200">
                    Affects {alert.assets.join(", ") || "an unknown asset"} · {alert.finding_count} finding
                    {alert.finding_count === 1 ? "" : "s"}
                  </p>
                  <p className="text-xs text-slate-400">{alert.reasons.join(" · ")}</p>
                  {alert.fix ? (
                    <p className="text-slate-300">
                      <span className="mr-2 rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-200">
                        Fix #{alert.fix.rank}
                      </span>
                      {alert.fix.title}
                    </p>
                  ) : (
                    <p className="text-xs text-slate-500">No grouped fix found for this CVE yet.</p>
                  )}
                </div>
              </li>
            ))}
          </ul>
          {alerts.length > 8 && (
            <details className="border-t border-slate-800">
              <summary className="cursor-pointer px-4 py-2.5 text-sm text-blue-300 hover:bg-slate-800/40">
                Show {alerts.length - 8} more threats
              </summary>
              <ul className="divide-y divide-slate-800 border-t border-slate-800">
            {alerts.slice(8).map((alert) => (
              <li key={alert.cve} className="grid gap-3 px-4 py-2.5 md:grid-cols-[10rem_minmax(0,1fr)]">
                <div className="space-y-1">
                  <span
                    className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ring-1 ${
                      alert.kev || alert.msf
                        ? "bg-red-500/15 text-red-300 ring-red-500/40"
                        : "bg-amber-500/15 text-amber-200 ring-amber-500/40"
                    }`}
                  >
                    {alert.kev ? "KNOWN EXPLOITED" : alert.msf ? "PUBLIC EXPLOIT" : `EPSS ${Math.round(alert.epss * 100)}%`}
                  </span>
                  <p>
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(alert.cve)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-sm font-medium text-blue-300 underline-offset-2 hover:underline"
                    >
                      {alert.cve}
                    </a>
                  </p>
                </div>
                <div className="min-w-0 space-y-1.5 text-sm">
                  <p className="text-slate-200">
                    Affects {alert.assets.join(", ") || "an unknown asset"} · {alert.finding_count} finding
                    {alert.finding_count === 1 ? "" : "s"}
                  </p>
                  <p className="text-xs text-slate-400">{alert.reasons.join(" · ")}</p>
                  {alert.fix ? (
                    <p className="text-slate-300">
                      <span className="mr-2 rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-200">
                        Fix #{alert.fix.rank}
                      </span>
                      {alert.fix.title}
                    </p>
                  ) : (
                    <p className="text-xs text-slate-500">No grouped fix found for this CVE yet.</p>
                  )}
                </div>
              </li>
            ))}
              </ul>
            </details>
          )}
        </section>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-5 text-sm text-slate-300">
        <h2 className="text-base font-semibold text-slate-100">How you get told about new threats</h2>
        <p className="mt-2 text-slate-400">
          Run <code className="rounded bg-slate-950 px-1.5 py-0.5 text-xs">python scripts/daily_alerts.py</code> once
          a day. It downloads the latest CISA known-exploited list and EPSS scores, re-checks every
          finding you have imported, and sends a Slack, Teams or webhook message only about threats
          that are new since the last run.
        </p>
      </section>
    </>
  );
}

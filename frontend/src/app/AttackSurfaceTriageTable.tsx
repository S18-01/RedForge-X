"use client";

import { useMemo, useState } from "react";

type Assessment = {
  finding_id: string;
  host_address: string;
  title: string;
  port: number;
  protocol: string;
  risk_score: number | null;
  severity: string;
  cvss_score: number | null;
  scoring_method: string;
  association: string;
  network_reachability_verified: boolean;
  exploitability_verified: boolean;
  recommendation: string;
  scanner_solution: string | null;
};

const PAGE_SIZE = 10;

const SEVERITY_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 text-red-300 ring-red-500/40",
  high: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
  medium: "bg-amber-500/15 text-amber-200 ring-amber-500/40",
  low: "bg-green-500/15 text-green-300 ring-green-500/40",
  informational: "bg-blue-500/15 text-blue-300 ring-blue-500/40",
};

function riskBar(score: number | null) {
  if (score === null) return "bg-slate-600";
  if (score >= 90) return "bg-red-500";
  if (score >= 70) return "bg-orange-500";
  if (score >= 40) return "bg-amber-400";
  return "bg-green-500";
}

export default function AttackSurfaceTriageTable({ assessments }: { assessments: Assessment[] }) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("all");

  const filtered = useMemo(() => assessments.filter((item) => {
    const text = `${item.title} ${item.host_address} ${item.finding_id} ${item.recommendation}`.toLowerCase();
    return (severity === "all" || item.severity === severity) && text.includes(query.trim().toLowerCase());
  }).sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1) || a.finding_id.localeCompare(b.finding_id)), [assessments, query, severity]);

  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const currentPage = Math.min(page, pages);
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const anyVerified = assessments.some((a) => a.network_reachability_verified || a.exploitability_verified);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Attack-Surface Triage</h2>
          <p className="mt-1 text-sm text-slate-400">
            {assessments.length.toLocaleString()} scanner-based assessments, highest risk first.
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          <input aria-label="Search triage assessments" type="search" value={query}
            onChange={(event) => { setQuery(event.target.value); setPage(1); }}
            placeholder="Search vulnerabilities or assets..."
            className="w-64 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
          <select aria-label="Triage severity" value={severity}
            onChange={(event) => { setSeverity(event.target.value); setPage(1); }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
            <option value="all">All severities</option>
            {["critical", "high", "medium", "low", "informational"].map((level) =>
              <option key={level} value={level}>{level}</option>)}
          </select>
        </div>
      </div>

      {!anyVerified && (
        <p className="rounded-lg border border-amber-700/50 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
          Scores come from scanner data only. No network path or exploit has been verified for any
          row, so treat risk as an estimate until you confirm reachability.
        </p>
      )}

      <p className="text-sm text-slate-400">{filtered.length.toLocaleString()} matching assessments</p>

      <div className="max-h-[26rem] overflow-auto rounded-lg border border-slate-800">
        <table className="w-full min-w-[820px] text-left text-xs">
          <thead className="sticky top-0 z-10 border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-3 py-2 font-semibold">Severity</th>
              <th className="px-3 py-2 font-semibold">Vulnerability / asset</th>
              <th className="px-3 py-2 font-semibold">Risk</th>
              <th className="px-3 py-2 font-semibold">Suggested action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {visible.map((item) => (
              <tr key={item.finding_id} className="align-top hover:bg-slate-800/40">
                <td className="px-3 py-2">
                  <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium capitalize ring-1 ${SEVERITY_STYLE[item.severity] ?? "bg-slate-800 text-slate-300 ring-slate-600"}`}>
                    {item.severity}
                  </span>
                </td>
                <td className="px-3 py-2">
                  <p className="line-clamp-2 max-w-md font-medium text-slate-100">{item.title}</p>
                  <p className="mt-1 break-all text-xs text-slate-500">
                    {item.host_address}{item.port > 0 ? `:${item.port}/${item.protocol}` : ""}
                    <span className="ml-2 text-slate-600">{item.association.replaceAll("_", " ")}</span>
                  </p>
                  {(item.network_reachability_verified || item.exploitability_verified) && (
                    <p className="mt-1 text-xs text-green-400">
                      {item.network_reachability_verified ? "Reachable (verified)" : ""}
                      {item.network_reachability_verified && item.exploitability_verified ? " · " : ""}
                      {item.exploitability_verified ? "Exploitable (verified)" : ""}
                    </p>
                  )}
                </td>
                <td className="whitespace-nowrap px-3 py-2">
                  <div className="flex items-center gap-2">
                    <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-800">
                      <div className={`h-full ${riskBar(item.risk_score)}`}
                        style={{ width: `${item.risk_score ?? 0}%` }} />
                    </div>
                    <span className="tabular-nums">{item.risk_score === null ? "n/a" : item.risk_score}</span>
                  </div>
                  <p className="text-xs text-slate-500">{item.scoring_method === "cvss" ? "from CVSS" : "estimate"}</p>
                </td>
                <td className="max-w-sm px-3 py-2 text-slate-300"><div className="line-clamp-3">
                  {item.scanner_solution ?? item.recommendation}
                </div></td>
              </tr>
            ))}
          </tbody>
        </table>
        {visible.length === 0 && <p className="p-4 text-sm text-slate-400">No assessments match these filters.</p>}
      </div>

      <div className="flex items-center justify-between gap-3">
        <span className="text-sm text-slate-400">Page {currentPage} of {pages.toLocaleString()}</span>
        <div className="flex gap-2">
          <button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)} className="rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-40">Previous</button>
          <button disabled={currentPage >= pages} onClick={() => setPage(currentPage + 1)} className="rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-40">Next</button>
        </div>
      </div>
    </div>
  );
}

"use client";

import { useMemo, useState } from "react";

export type RemediationAction = {
  action_id: string;
  priority_rank: number;
  host_address: string;
  action: string;
  action_source: string;
  finding_ids: string[];
  finding_count: number;
  scored_finding_count: number;
  highest_risk_score: number | null;
  risk_score_points_addressed: number;
  estimated_risk_reduction_points: number;
  estimate_assumption: string;
  effort_hours: number | null;
  network_reachability_verified: boolean;
  exploitability_verified: boolean;
};

const PAGE_SIZE = 6;
const fmt = (value: number) => value.toLocaleString(undefined, { maximumFractionDigits: 2 });

export default function RemediationIntelligenceTable({
  actions,
  findingCount,
  baselinePoints,
  disclaimer,
}: {
  actions: RemediationAction[];
  findingCount: number;
  baselinePoints: number;
  disclaimer: string;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    return actions.filter((a) =>
      !term || [a.action_id, a.host_address, a.action, a.action_source, ...a.finding_ids]
        .some((value) => value.toLowerCase().includes(term))
    );
  }, [actions, query]);
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const currentPage = Math.min(page, pages);
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);

  function exportCsv() {
    const headers = ["Rank", "Action ID", "Host", "Recommended action", "Source", "Findings", "Highest risk score", "Hypothetical score points addressed", "Finding IDs"];
    const rows = filtered.map((a) => [a.priority_rank, a.action_id, a.host_address, a.action, a.action_source, a.finding_count, a.highest_risk_score ?? "", a.estimated_risk_reduction_points, a.finding_ids.join("; ")]);
    const escape = (value: string | number) => `"${String(value).replace(/"/g, '""')}"`;
    const csv = [headers, ...rows].map((row) => row.map(escape).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "redforge-remediation-actions.csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">Remediation Intelligence</h2>
        <p className="mt-2 text-sm text-slate-400">
          {actions.length} ranked remediation actions across {findingCount} scanner assessments.
          Grouped by host and recommendation; not verified fixes.
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-700 bg-slate-950 p-4"><p className="text-xs text-slate-400">Ranked actions</p><p className="mt-1 text-2xl font-semibold">{actions.length}</p></div>
        <div className="rounded-lg border border-slate-700 bg-slate-950 p-4"><p className="text-xs text-slate-400">Scanner findings</p><p className="mt-1 text-2xl font-semibold">{findingCount}</p></div>
        <div className="rounded-lg border border-slate-700 bg-slate-950 p-4"><p className="text-xs text-slate-400">Baseline risk-score points</p><p className="mt-1 text-2xl font-semibold">{fmt(baselinePoints)}</p></div>
      </div>
      <div className="flex flex-wrap gap-3">
        <input
          aria-label="Search remediation actions"
          className="min-w-52 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          placeholder="Search action, host, or finding ID..."
          value={query}
          onChange={(event) => { setQuery(event.target.value); setPage(1); }}
        />
        <button type="button" onClick={exportCsv} className="rounded-lg border border-slate-600 px-4 py-2 text-sm hover:bg-slate-800">Export filtered CSV</button>
      </div>
      <p className="text-sm text-slate-400">{filtered.length} matching actions, sorted by backend priority.</p>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <thead className="border-b border-slate-700 text-xs uppercase text-slate-400"><tr><th className="px-3 py-3">Rank</th><th className="px-3 py-3">Host / Action</th><th className="px-3 py-3">Findings</th><th className="px-3 py-3">Highest risk</th><th className="px-3 py-3">Hypothetical score points addressed</th></tr></thead>
          <tbody>
            {visible.map((a) => (
              <tr key={a.action_id} className="border-b border-slate-800 align-top">
                <td className="px-3 py-2 font-semibold text-red-300">#{a.priority_rank}<div className="mt-1 text-xs font-normal text-slate-400">{a.action_id}</div></td>
                <td className="max-w-lg px-3 py-2"><div className="font-medium">{a.host_address}</div><div className="mt-1 line-clamp-2 break-words text-slate-300">{a.action}</div><div className="mt-1 text-xs text-slate-500">{a.action_source.replaceAll("_", " ")} · Reachability and exploitability unverified</div></td>
                <td className="px-3 py-2">{a.finding_count}</td>
                <td className="px-3 py-2">{a.highest_risk_score === null ? "Unscored" : `${fmt(a.highest_risk_score)}/100`}</td>
                <td className="px-3 py-2 font-medium">{fmt(a.estimated_risk_reduction_points)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <p className="py-6 text-center text-sm text-slate-400">No matching actions.</p>}
      </div>
      <div className="flex items-center justify-between gap-3 text-sm">
        <button type="button" disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)} className="rounded-lg border border-slate-700 px-3 py-2 disabled:opacity-40">Previous</button>
        <span>Page {currentPage} of {pages}</span>
        <button type="button" disabled={currentPage === pages} onClick={() => setPage(currentPage + 1)} className="rounded-lg border border-slate-700 px-3 py-2 disabled:opacity-40">Next</button>
      </div>
      <p className="text-xs leading-relaxed text-amber-300">{disclaimer} The hypothetical score-point totals are not percentages, probabilities, financial losses, or measured security improvements. Remediation effort has not been estimated.</p>
    </div>
  );
}

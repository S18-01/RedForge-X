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

const PAGE_SIZE = 5;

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

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-semibold">Attack-Surface Triage</h2>
        <p className="mt-1 text-sm text-slate-400">
          {assessments.length} scanner-based assessments. Service associations are not verified network paths or confirmed exploits.
        </p>
      </div>
      <div className="flex flex-wrap gap-3">
        <input aria-label="Search triage assessments" type="search" value={query}
          onChange={(event) => { setQuery(event.target.value); setPage(1); }}
          placeholder="Search vulnerabilities or assets..."
          className="min-w-52 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
        <select aria-label="Triage severity" value={severity}
          onChange={(event) => { setSeverity(event.target.value); setPage(1); }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
          <option value="all">All severities</option>
          {['critical', 'high', 'medium', 'low', 'informational'].map((level) =>
            <option key={level} value={level}>{level}</option>)}
        </select>
      </div>
      <p className="text-sm text-slate-400">{filtered.length} matching assessments, highest priority first</p>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[850px] text-left text-sm">
          <thead className="border-b border-slate-700 text-slate-400">
            <tr><th className="px-3 py-3">Vulnerability / Asset</th><th className="px-3 py-3">Risk</th><th className="px-3 py-3">Association</th><th className="px-3 py-3">Recommended action</th></tr>
          </thead>
          <tbody>
            {visible.map((item) => <tr key={item.finding_id} className="border-b border-slate-800 align-top">
              <td className="px-3 py-3"><div className="font-medium text-slate-100">{item.title}</div><div className="mt-1 break-all text-xs text-slate-400">{item.host_address}{item.port > 0 ? `:${item.port}/${item.protocol}` : ""}</div></td>
              <td className="whitespace-nowrap px-3 py-3"><div className="font-semibold">{item.risk_score === null ? "Unscored" : `${item.risk_score}/100`}</div><div className="text-xs text-slate-400">{item.severity} · {item.scoring_method === "cvss" ? "CVSS" : "Estimate"}</div></td>
              <td className="px-3 py-3"><div>{item.association.replaceAll("_", " ")}</div><div className="mt-1 text-xs text-amber-300">Reachability: {item.network_reachability_verified ? "verified" : "not verified"}</div><div className="text-xs text-amber-300">Exploitability: {item.exploitability_verified ? "verified" : "not verified"}</div></td>
              <td className="px-3 py-3"><div>{item.recommendation}</div>{item.scanner_solution && <div className="mt-1 text-xs text-slate-400">Scanner guidance: {item.scanner_solution}</div>}</td>
            </tr>)}
          </tbody>
        </table>
        {visible.length === 0 && <p className="p-4 text-sm text-slate-400">No assessments match these filters.</p>}
      </div>
      <div className="flex items-center justify-end gap-3">
        <button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)} className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-40">Previous</button>
        <span className="text-sm text-slate-400">Page {currentPage} of {pages}</span>
        <button disabled={currentPage >= pages} onClick={() => setPage(currentPage + 1)} className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-40">Next</button>
      </div>
    </div>
  );
}

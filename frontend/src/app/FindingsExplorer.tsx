"use client";

import { useMemo, useState } from "react";

type Finding = {
  id: number;
  host_address: string;
  component: string;
  vulnerability_key: string;
  title: string;
  sources: string[];
  evidence_count: number;
  confidence_score: number;
  confidence_level: string;
  independent_sources: number;
  risk_score: number | null;
  severity: string;
  cvss_score: number | null;
  scoring_method: string;
};

export default function FindingsExplorer({ findings }: { findings: Finding[] }) {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [sortBy, setSortBy] = useState("risk");
  const pageSize = 3;

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return findings.filter((f) => {
      const matchesText = !query ||
        [f.vulnerability_key, f.host_address, f.component, f.title, ...f.sources]
          .some((value) => value.toLowerCase().includes(query));
      return matchesText && (severityFilter === "all" || f.severity === severityFilter);
    }).sort((a, b) => {
      if (sortBy === "risk") return (b.risk_score ?? -1) - (a.risk_score ?? -1) || a.id - b.id;
      if (sortBy === "confidence") return b.confidence_score - a.confidence_score || a.id - b.id;
      return a.id - b.id;
    });
  }, [findings, search, severityFilter, sortBy]);

  function exportCsv() {
    const columns = ["vulnerability_key", "host_address", "component", "title", "severity", "risk_score", "scoring_method", "cvss_score", "confidence_score", "confidence_level", "evidence_count", "sources"] as const;
    const escapeCsv = (value: unknown) => `"${String(value ?? "").replaceAll('"', '""')}"`;
    const rows = [columns.join(","), ...filtered.map((f) => columns.map((key) => escapeCsv(key === "sources" ? f.sources.join(";") : f[key])).join(","))];
    const url = URL.createObjectURL(new Blob([rows.join("\r\n")], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "redforge-prioritized-findings.csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const visible = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  return (
    <div className="space-y-4">
      <input
        type="search"
        value={search}
        onChange={(e) => { setSearch(e.target.value); setPage(1); }}
        placeholder="Search CVE, asset, package, or scanner..."
        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white outline-none focus:border-cyan-500"
      />
      <div className="flex flex-wrap items-center gap-3">
        <label className="text-sm text-slate-300">Severity
          <select aria-label="Filter by severity" value={severityFilter} onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }} className="ml-2 rounded-lg border border-slate-700 bg-slate-950 p-2 text-white">
            <option value="all">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
            <option value="unknown">Unknown</option>
          </select>
        </label>
        <label className="text-sm text-slate-300">Sort
          <select aria-label="Sort findings" value={sortBy} onChange={(e) => { setSortBy(e.target.value); setPage(1); }} className="ml-2 rounded-lg border border-slate-700 bg-slate-950 p-2 text-white">
            <option value="risk">Highest risk first</option>
            <option value="confidence">Highest confidence first</option>
            <option value="id">Original order</option>
          </select>
        </label>
        <button type="button" onClick={exportCsv} className="rounded-lg border border-cyan-700 px-4 py-2 text-sm text-cyan-300">Export filtered CSV</button>
      </div>
      <p className="text-sm text-slate-400">{filtered.length} matching findings. Scores based on severity are estimates, not measured exploit likelihood.</p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-700 text-slate-400">
            <tr>
              <th className="p-3">Vulnerability</th>
              <th className="p-3">Asset</th>
              <th className="p-3">Component</th>
              <th className="p-3">Scanner</th>
              <th className="p-3">Evidence</th>
              <th className="p-3">Confidence</th>
              <th className="p-3">Risk priority</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((f) => (
              <tr key={f.id} className="border-b border-slate-800">
                <td className="p-3">
                  <div className="font-medium">{f.vulnerability_key}</div>
                  <div className="max-w-xs truncate text-slate-400" title={f.title}>{f.title}</div>
                </td>
                <td className="p-3">{f.host_address}</td>
                <td className="p-3">{f.component}</td>
                <td className="p-3">{f.sources.join(", ")}</td>
                <td className="p-3">{f.evidence_count}</td>
                <td className="p-3"><span className="rounded-md bg-slate-800 px-2 py-1 text-xs font-medium text-emerald-300">{Math.round(f.confidence_score * 100)}% {f.confidence_level.replaceAll("_", " ")}</span></td>
                <td className="p-3">
                  <span className="rounded-md bg-slate-800 px-2 py-1 text-xs font-medium text-amber-300">
                    {f.risk_score === null ? "Unscored" : `${f.risk_score}/100`}
                  </span>
                  <div className="mt-1 text-xs text-slate-400" title={f.scoring_method === "severity_fallback" ? "Estimated from severity, not an official CVSS score" : f.scoring_method}>
                    {f.severity} · {f.scoring_method === "cvss" ? "CVSS" : f.scoring_method === "severity_fallback" ? "Estimate" : "No scanner score"}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between gap-3">
        <button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)}
          className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-40">
          Previous
        </button>
        <span className="text-sm text-slate-400">Page {currentPage} of {pages}</span>
        <button disabled={currentPage >= pages} onClick={() => setPage(currentPage + 1)}
          className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-40">
          Next
        </button>
      </div>
    </div>
  );
}




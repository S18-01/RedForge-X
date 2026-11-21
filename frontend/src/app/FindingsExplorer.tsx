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
};

export default function FindingsExplorer({ findings }: { findings: Finding[] }) {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 3;

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return findings;
    return findings.filter((f) =>
      [f.vulnerability_key, f.host_address, f.component, f.title, ...f.sources]
        .some((value) => value.toLowerCase().includes(query))
    );
  }, [findings, search]);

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
      <p className="text-sm text-slate-400">{filtered.length} matching findings</p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-700 text-slate-400">
            <tr>
              <th className="p-3">Vulnerability</th>
              <th className="p-3">Asset</th>
              <th className="p-3">Component</th>
              <th className="p-3">Scanner</th>
              <th className="p-3">Evidence</th>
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


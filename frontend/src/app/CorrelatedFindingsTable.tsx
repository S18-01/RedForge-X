import FindingsExplorer from "./FindingsExplorer";
import { API_BASE } from "../lib/api";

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

type FindingsResponse = {
  count: number;
  findings: Finding[];
};

const PAGE = 200;

async function fetchPage(offset: number): Promise<FindingsResponse> {
  const response = await fetch(`${API_BASE}/api/correlated-findings?limit=${PAGE}&offset=${offset}`, {
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`API returned ${response.status}`);
  }
  return (await response.json()) as FindingsResponse;
}

// First page tells us the total; the remaining pages are then fetched in parallel instead of one after another.
async function loadFindings(): Promise<FindingsResponse | null> {
  try {
    const first = await fetchPage(0);
    const total = first.count;
    const offsets: number[] = [];
    for (let offset = PAGE; offset < total; offset += PAGE) offsets.push(offset);
    const rest = await Promise.all(offsets.map(fetchPage));
    const findings: Finding[] = [...first.findings];
    for (const batch of rest) findings.push(...batch.findings);
    if (findings.length < total) {
      throw new Error("Incomplete findings response");
    }
    return { count: total, findings };
  } catch {
    return null;
  }
}

export default async function CorrelatedFindingsTable() {
  const data = await loadFindings();
  if (data === null) {
    return (
      <p className="text-sm text-amber-400">
        Findings unavailable. Check that FastAPI is running.
      </p>
    );
  }
  return (<div><p className="mb-4 text-sm text-slate-400">{data.count} correlated findings available.</p><FindingsExplorer findings={data.findings} /></div>);
}

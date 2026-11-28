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

async function loadFindings(): Promise<FindingsResponse | null> {
  try {
    const findings: Finding[] = [];
    let total = 0;

    do {
      const response = await fetch(
        `${API_BASE}/api/correlated-findings?limit=200&offset=${findings.length}`,
        { cache: "no-store" }
      );

      if (!response.ok) {
        throw new Error(`API returned ${response.status}`);
      }

      const batch = (await response.json()) as FindingsResponse;
      total = batch.count;

      if (batch.findings.length === 0 && findings.length < total) {
        throw new Error("Incomplete findings response");
      }

      findings.push(...batch.findings);
    } while (findings.length < total);

    const data: FindingsResponse = { count: total, findings };

    return data;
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

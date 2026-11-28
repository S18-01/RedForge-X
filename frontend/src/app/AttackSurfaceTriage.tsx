import AttackSurfaceTriageTable from "./AttackSurfaceTriageTable";
import { API_BASE } from "../lib/api";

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

type TriageResponse = {
  count: number;
  assessments: Assessment[];
};

async function loadAssessments(): Promise<Assessment[] | null> {
  try {
    const assessments: Assessment[] = [];
    let count = 0;
    do {
      const response = await fetch(
        `${API_BASE}/api/attack-surface/triage?limit=200&offset=${assessments.length}`,
        { cache: "no-store" }
      );
      if (!response.ok) throw new Error(`Triage API returned ${response.status}`);
      const batch = (await response.json()) as TriageResponse;
      count = batch.count;
      if (assessments.length < count && batch.assessments.length === 0) {
        throw new Error("Incomplete triage response");
      }
      assessments.push(...batch.assessments);
    } while (assessments.length < count);

    return assessments;
  } catch {
    return null;
  }
}

export default async function AttackSurfaceTriage() {
  const data = await loadAssessments();
  if (data === null) {
    return (
      <div>
        <h2 className="text-xl font-semibold">Attack-Surface Triage</h2>
        <p className="mt-2 text-sm text-amber-400">
          Triage data unavailable. Check the FastAPI backend and reload the dashboard.
        </p>
      </div>
    );
  }
  return (<AttackSurfaceTriageTable assessments={data} />);
}

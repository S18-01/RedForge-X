import RemediationIntelligenceTable, { type RemediationAction } from "./RemediationIntelligenceTable";

type PlanResponse = {
  action_count: number;
  finding_count: number;
  baseline_risk_score_points: number;
  methodology: string;
  risk_reduction_disclaimer: string;
  effort_estimated: boolean;
  actions: RemediationAction[];
};

export default async function RemediationIntelligence() {
  try {
    const actions: RemediationAction[] = [];
    let plan: PlanResponse | null = null;
    do {
      const response = await fetch(
        `http://127.0.0.1:8000/api/remediation/intelligence?limit=200&offset=${actions.length}`,
        { cache: "no-store" }
      );
      if (!response.ok) throw new Error(`Remediation API returned ${response.status}`);
      const batch = (await response.json()) as PlanResponse;
      plan = batch;
      if (actions.length < batch.action_count && batch.actions.length === 0) {
        throw new Error("Incomplete remediation action response");
      }
      actions.push(...batch.actions);
    } while (plan !== null && actions.length < plan.action_count);

    if (!plan) throw new Error("Missing remediation plan");
    return (
      <RemediationIntelligenceTable
        actions={actions}
        findingCount={plan.finding_count}
        baselinePoints={plan.baseline_risk_score_points}
        disclaimer={plan.risk_reduction_disclaimer}
      />
    );
  } catch {
    return (
      <div>
        <h2 className="text-xl font-semibold">Remediation Intelligence</h2>
        <p className="mt-2 text-sm text-amber-400">
          Remediation actions unavailable. Verify the FastAPI backend and reload.
        </p>
      </div>
    );
  }
}

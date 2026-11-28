import { API_BASE, serverAuthHeaders } from "../lib/api";
import FixTowers from "./FixTowers";

type Fix = {
  rank: number;
  title: string;
  kind: string;
  where: string[];
  finding_count: number;
  cves: string[];
  share_of_total_risk: number;
  effort_hours: number;
  why: string[];
  steps: string[];
  verify: string;
};

type Plan = {
  finding_count: number;
  fix_count: number;
  shown: number;
  note: string;
  intel_note?: string;
  intel_is_sample?: boolean;
  fixes: Fix[];
};

async function getPlan(): Promise<Plan | null> {
  try {
    const response = await fetch(`${API_BASE}/api/fix-plan?top=10`, {
      cache: "no-store",
      headers: serverAuthHeaders(),
    });
    if (!response.ok) return null;
    return (await response.json()) as Plan;
  } catch {
    return null;
  }
}

export default async function FixPlan() {
  const plan = await getPlan();

  if (plan === null) {
    return (
      <section className="mb-10 rounded-xl border border-amber-700 bg-amber-950 p-6 text-amber-200">
        <h2 className="text-xl font-semibold">Fix these first</h2>
        <p className="mt-2 text-sm">
          The fix plan could not be loaded. Check that the API is running and that an API key is
          set for this dashboard if the API requires one.
        </p>
      </section>
    );
  }

  if (plan.fix_count === 0) {
    return (
      <section className="mb-10 rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-xl font-semibold">Fix these first</h2>
        <p className="mt-2 text-sm text-slate-400">
          Nothing to fix yet. Upload a Trivy, Nuclei or Nessus report below and the plan appears here.
        </p>
      </section>
    );
  }

  return (
    <section className="mb-10 rounded-xl border border-red-900 bg-slate-900 p-6">
      <h2 className="text-xl font-semibold">Fix these first</h2>
      <p className="mt-1 text-sm text-slate-400">
        {plan.finding_count} findings grouped into {plan.fix_count} fixes. Ordered by risk removed
        per hour of work. Showing the top {plan.shown}.
      </p>

      <FixTowers
        fixes={plan.fixes.map((f) => ({
          rank: f.rank,
          title: f.title,
          share: f.share_of_total_risk,
          findings: f.finding_count,
        }))}
      />

      <ol className="mt-6 space-y-4">
        {plan.fixes.map((fix) => (
          <li key={fix.rank} className="rounded-lg border border-slate-800 bg-slate-950 p-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-lg font-semibold">
                <span className="mr-3 text-red-400">#{fix.rank}</span>
                {fix.title}
              </h3>
              <p className="text-sm text-slate-400">
                about {fix.effort_hours} h of work · clears {(fix.share_of_total_risk * 100).toFixed(0)}% of
                total risk · {fix.finding_count} finding{fix.finding_count === 1 ? "" : "s"}
              </p>
            </div>

            <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
              {fix.why.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>

            <details className="mt-3 text-sm text-slate-300">
              <summary className="cursor-pointer text-slate-400">How to fix and check it</summary>
              <ol className="mt-2 list-decimal space-y-1 pl-5">
                {fix.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <p className="mt-2 text-slate-400">{fix.verify}</p>
              {fix.cves.length > 0 && (
                <p className="mt-2 text-xs text-slate-500">{fix.cves.join(", ")}</p>
              )}
            </details>
          </li>
        ))}
      </ol>

      {plan.intel_note && (
        <p className={`mt-5 text-xs ${plan.intel_is_sample ? "text-amber-400" : "text-slate-500"}`}>
          {plan.intel_note}
        </p>
      )}
      <p className="mt-2 text-xs text-slate-500">{plan.note}</p>
    </section>
  );
}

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
  automation?: { mode: "auto" | "guided"; reason: string; command: string };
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

async function getPlan(top: number): Promise<Plan | null> {
  try {
    const response = await fetch(`${API_BASE}/api/fix-plan?top=${top}`, {
      cache: "no-store",
      headers: serverAuthHeaders(),
    });
    if (!response.ok) return null;
    return (await response.json()) as Plan;
  } catch {
    return null;
  }
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950 px-4 py-3">
      <p className="text-xs text-slate-400">{label}</p>
      <p className="mt-1 text-xl font-semibold">{value}</p>
    </div>
  );
}

export default async function FixPlan({ top = 10, compact = false }: { top?: number; compact?: boolean }) {
  const plan = await getPlan(top);

  if (plan === null) {
    return (
      <section className="rounded-xl border border-amber-700 bg-amber-950 p-6 text-amber-200">
        <h2 className="text-lg font-semibold">Fix plan unavailable</h2>
        <p className="mt-2 text-sm">
          The fix plan could not be loaded. Check that the API is running and that an API key is
          set for this dashboard if the API requires one.
        </p>
      </section>
    );
  }

  if (plan.fix_count === 0) {
    return (
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-lg font-semibold">Nothing to fix yet</h2>
        <p className="mt-2 text-sm text-slate-400">
          Upload a Trivy, Nuclei or Nessus report in the Findings section and the plan appears here.
        </p>
      </section>
    );
  }

  const topShare = plan.fixes[0]?.share_of_total_risk ?? 0;
  const maxShare = Math.max(...plan.fixes.map((f) => f.share_of_total_risk), 0.0001);

  return (
    <section className="space-y-4">
      {!compact && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Stat label="Unique findings (duplicates merged)" value={plan.finding_count.toLocaleString()} />
          <Stat label="Grouped into fixes" value={plan.fix_count.toLocaleString()} />
          <Stat label="Top fix removes" value={`${(topShare * 100).toFixed(1)}% of risk`} />
          <Stat
            label="Top fix covers"
            value={`${plan.fixes[0]?.finding_count ?? 0} findings`}
          />
        </div>
      )}

      {!compact && (
        <FixTowers
          fixes={plan.fixes.map((f) => ({
            rank: f.rank,
            title: f.title,
            share: f.share_of_total_risk,
            findings: f.finding_count,
          }))}
        />
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900">
        <div className="hidden grid-cols-[3rem_minmax(0,1fr)_11rem_6rem_6rem] gap-4 border-b border-slate-800 px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-500 md:grid">
          <span>Rank</span>
          <span>Fix</span>
          <span>Risk removed</span>
          <span className="text-right">Effort</span>
          <span className="text-right">Findings</span>
        </div>

        <ol className="divide-y divide-slate-800">
          {plan.fixes.map((fix) => (
            <li key={fix.rank}>
              <details className="group">
                <summary className="grid cursor-pointer list-none grid-cols-[2.5rem_minmax(0,1fr)] items-center gap-x-4 gap-y-2 px-4 py-2.5 hover:bg-slate-800/40 md:grid-cols-[3rem_minmax(0,1fr)_11rem_6rem_6rem]">
                  <span className="grid h-8 w-8 place-items-center rounded-md bg-red-500/15 text-sm font-semibold text-red-300 ring-1 ring-red-500/30">
                    {fix.rank}
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium leading-snug text-slate-100">{fix.title}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      <span className="mr-2 rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                        {fix.kind}
                      </span>
                      {fix.where[0] ?? ""}
                      {fix.automation && (
                        <span
                          className={`ml-2 rounded px-1.5 py-0.5 ring-1 ${
                            fix.automation.mode === "auto"
                              ? "bg-green-500/10 text-green-300 ring-green-500/40"
                              : "bg-amber-500/10 text-amber-200 ring-amber-500/40"
                          }`}
                        >
                          {fix.automation.mode === "auto" ? "Can auto-fix" : "Needs a person"}
                        </span>
                      )}
                    </p>
                  </div>
                  <div className="col-span-2 flex items-center gap-3 md:col-span-1">
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-red-500 to-amber-400"
                        style={{ width: `${(fix.share_of_total_risk / maxShare) * 100}%` }}
                      />
                    </div>
                    <span className="w-14 text-right text-sm tabular-nums text-slate-200">
                      {(fix.share_of_total_risk * 100).toFixed(1)}%
                    </span>
                  </div>
                  <span className="hidden text-right text-sm tabular-nums text-slate-300 md:block">
                    ~{fix.effort_hours} h
                  </span>
                  <span className="hidden text-right text-sm tabular-nums text-slate-300 md:block">
                    {fix.finding_count}
                  </span>
                </summary>

                <div className="grid gap-5 border-t border-slate-800 bg-slate-950/60 px-4 py-5 text-sm md:grid-cols-2 md:pl-[4.75rem]">
                  <div>
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                      Why it ranks here
                    </p>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-300">
                      {fix.why.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                      How to fix it
                    </p>
                    <ol className="mt-2 list-decimal space-y-1 pl-5 text-slate-300">
                      {fix.steps.map((step) => (
                        <li key={step}>{step}</li>
                      ))}
                    </ol>
                    <p className="mt-3 text-slate-400">
                      <span className="font-medium text-slate-300">Check it worked: </span>
                      {fix.verify}
                    </p>
                  </div>
                  {fix.automation && (
                    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3 md:col-span-2">
                      <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        {fix.automation.mode === "auto" ? "Automatic fix" : "Why this needs a person"}
                      </p>
                      <p className="mt-1 text-slate-300">{fix.automation.reason}</p>
                      {fix.automation.mode === "auto" && (
                        <>
                          <p className="mt-2 text-xs text-slate-400">
                            Run this on a machine with Docker. It builds a patched copy of the image and rescans it.
                            Nothing is deployed until you do it.
                          </p>
                          <code className="mt-1 block break-all rounded bg-slate-950 px-2 py-1.5 text-xs text-green-300">
                            {fix.automation.command}
                          </code>
                        </>
                      )}
                    </div>
                  )}
                  {fix.cves.length > 0 && (
                    <p className="text-xs text-slate-500 md:col-span-2">{fix.cves.join(", ")}</p>
                  )}
                </div>
              </details>
            </li>
          ))}
        </ol>
      </div>

      {compact ? (
        <p className="text-xs text-slate-500">
          Showing the top {plan.shown} of {plan.fix_count.toLocaleString()} fixes. Open the Fix plan
          section for the full list, the 3D view and the steps for each fix.
        </p>
      ) : (
        <>
          {plan.intel_note && (
            <p className={`text-xs ${plan.intel_is_sample ? "text-amber-400" : "text-slate-500"}`}>
              {plan.intel_note}
            </p>
          )}
          <p className="text-xs text-slate-500">{plan.note}</p>
        </>
      )}
    </section>
  );
}

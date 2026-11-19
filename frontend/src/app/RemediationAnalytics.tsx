type RemediationResult = {
  baseline_probability: number;
  remediated_probability: number;
  absolute_risk_reduction: number;
  relative_risk_reduction: number;
  trials: number;
  seed: number;
};

export type RemediationData = {
  scenario: string;
  synthetic: boolean;
  attack_path_probabilities: number[];
  target_step: number;
  scenarios: Record<string, RemediationResult>;
};

export default function RemediationAnalytics({
  data,
}: {
  data: RemediationData;
}) {
  const labels: Record<string, string> = {
    no_patch: "No Remediation",
    partial_patch: "Partial Remediation",
    complete_patch: "Complete Remediation",
  };

  const percent = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-950 p-6 text-white">
      <div className="mb-6">
        <h2 className="text-2xl font-bold">
          What-If Remediation Intelligence
        </h2>
        <p className="mt-2 text-sm text-slate-400">
          Compare modeled attack success before and after security fixes.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        {Object.entries(data.scenarios).map(([key, result]) => (
          <div
            key={key}
            className="rounded-xl border border-slate-700 bg-slate-900 p-5"
          >
            <h3 className="mb-4 font-semibold">
              {labels[key] ?? key}
            </h3>

            <p className="text-sm text-slate-400">
              Before Remediation
            </p>
            <p className="mb-4 text-2xl font-bold">
              {percent(result.baseline_probability)}
            </p>

            <p className="text-sm text-slate-400">
              After Remediation
            </p>
            <p className="mb-4 text-2xl font-bold text-cyan-400">
              {percent(result.remediated_probability)}
            </p>

            <div className="mb-3 h-3 overflow-hidden rounded-full bg-slate-700">
              <div
                className="h-full rounded-full bg-cyan-500"
                style={{
                  width: `${Math.min(
                    100,
                    Math.max(
                      0,
                      result.remediated_probability * 100
                    )
                  )}%`,
                }}
              />
            </div>

            <p className="text-sm text-slate-400">
              Relative Risk Reduction
            </p>
            <p className="text-xl font-bold text-emerald-400">
              {percent(result.relative_risk_reduction)}
            </p>
          </div>
        ))}
      </div>

      <p className="mt-5 text-xs text-slate-500">
        Synthetic demonstration using independent attack-step
        probabilities. Results are simulated estimates, not
        observed security outcomes.
      </p>
    </section>
  );
}

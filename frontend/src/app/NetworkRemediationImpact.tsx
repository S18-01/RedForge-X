export type NetworkRemediationData = {
  scenario: string;
  synthetic: boolean;
  remediation: {
    type: string;
    flow_index: number;
    blocked_port: number;
  };
  before: {
    reachable: boolean;
    correlated_probability: number;
  };
  after: {
    reachable: boolean;
    correlated_probability: number;
    reason?: string;
  };
  absolute_risk_reduction: number;
  relative_risk_reduction: number;
};

export default function NetworkRemediationImpact({
  data,
}: {
  data: NetworkRemediationData;
}) {
  const percent = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-950 p-6 text-white">
      <h2 className="text-2xl font-bold">
        Network Remediation Impact
      </h2>

      <p className="mt-2 text-sm text-slate-400">
        Evaluate how network segmentation changes a modeled attack path.
      </p>

      <div className="mt-6 rounded-xl border border-slate-700 bg-slate-900 p-5">
        <p className="text-sm text-slate-400">
          Applied Security Control
        </p>
        <p className="mt-2 text-lg font-semibold">
          Block TCP Port {data.remediation.blocked_port}
        </p>
        <p className="mt-1 text-sm text-slate-400">
          Network flow index: {data.remediation.flow_index}
        </p>
      </div>

      <div className="mt-5 grid gap-4 md:grid-cols-3">
        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">
            Before Remediation
          </p>
          <p className="mt-2 text-2xl font-bold">
            {percent(data.before.correlated_probability)}
          </p>
          <p className="mt-2 text-sm">
            {data.before.reachable ? "Reachable" : "Blocked"}
          </p>
        </div>

        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">
            After Remediation
          </p>
          <p className="mt-2 text-2xl font-bold text-cyan-400">
            {percent(data.after.correlated_probability)}
          </p>
          <p className="mt-2 text-sm">
            {data.after.reachable ? "Reachable" : "Blocked"}
          </p>
        </div>

        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">
            Relative Risk Reduction
          </p>
          <p className="mt-2 text-2xl font-bold text-emerald-400">
            {percent(data.relative_risk_reduction)}
          </p>
        </div>
      </div>

      <p className="mt-5 text-xs text-slate-500">
        Synthetic network topology and simulated attack probabilities.
        This result applies to the selected path only, not every
        possible route to the protected asset.
      </p>
    </section>
  );
}

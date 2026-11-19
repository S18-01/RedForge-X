type AttackPath = {
  reachable: boolean;
  independent_probability: number;
  correlated_probability: number;
  reason?: string;
  path: {
    steps: {
      source: string;
      destination: string;
      port: number;
      reachable: boolean;
    }[];
  };
};

export type NetworkSimulationData = {
  scenario: string;
  synthetic: boolean;
  network_zones: string[];
  crown_jewels: {
    name: string;
    host: string;
    value: number;
  }[];
  allowed_path: AttackPath;
  blocked_path: AttackPath;
};

export default function NetworkSecurityAnalytics({
  data,
}: {
  data: NetworkSimulationData;
}) {
  const percentage = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  const paths = [
    { name: "Permitted Attack Path", result: data.allowed_path },
    { name: "Blocked Attack Path", result: data.blocked_path },
  ];

  return (
    <section className="mt-10">
      <h2 className="text-xl font-semibold">
        Network Security Intelligence
      </h2>
      <p className="mt-1 text-sm text-slate-400">
        Topology-aware synthetic attack-path analysis
      </p>

      <div className="mt-5 grid gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
          <p className="text-sm text-slate-400">Network Zones</p>
          <p className="mt-2 text-3xl font-bold">
            {data.network_zones.length}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            {data.network_zones.join(" / ")}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
          <p className="text-sm text-slate-400">Crown Jewels</p>
          <p className="mt-2 text-3xl font-bold">
            {data.crown_jewels.length}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            Protected assets in the demo topology
          </p>
        </div>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        {paths.map(({ name, result }) => (
          <div
            key={name}
            className="rounded-xl border border-slate-800 bg-slate-900 p-6"
          >
            <h3 className="font-semibold">{name}</h3>

            <p className={`mt-3 text-sm font-medium ${
              result.reachable
                ? "text-amber-400"
                : "text-emerald-400"
            }`}>
              {result.reachable ? "Reachable" : "Blocked"}
            </p>

            <div className="mt-5 grid grid-cols-2 gap-4">
              <div>
                <p className="text-xs text-slate-400">Independent</p>
                <p className="mt-1 text-2xl font-bold">
                  {percentage(result.independent_probability)}
                </p>
              </div>

              <div>
                <p className="text-xs text-slate-400">Correlated</p>
                <p className="mt-1 text-2xl font-bold">
                  {percentage(result.correlated_probability)}
                </p>
              </div>
            </div>

            <div className="mt-5 space-y-2">
              {result.path.steps.map((step, index) => (
                <div
                  key={index}
                  className="rounded-lg bg-slate-800/60 p-3 text-xs"
                >
                  <span className="text-slate-300">
                    {step.source} ? {step.destination}:{step.port}
                  </span>
                  <span className={`ml-2 ${
                    step.reachable
                      ? "text-emerald-400"
                      : "text-red-400"
                  }`}>
                    {step.reachable ? "Allowed" : "Denied"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      <div className="mt-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h3 className="font-semibold">Protected Assets</h3>
        <div className="mt-4 space-y-3">
          {data.crown_jewels.map((asset) => (
            <div
              key={asset.host}
              className="flex items-center justify-between gap-4 text-sm"
            >
              <div>
                <p className="font-medium">{asset.name}</p>
                <p className="text-xs text-slate-500">{asset.host}</p>
              </div>
              <p className="font-semibold">
                ${asset.value.toLocaleString()}
              </p>
            </div>
          ))}
        </div>
        <p className="mt-4 text-xs text-slate-500">
          Asset values and attack probabilities are illustrative assumptions.
          They are not verified financial losses or measured exploit rates.
        </p>
      </div>
    </section>
  );
}

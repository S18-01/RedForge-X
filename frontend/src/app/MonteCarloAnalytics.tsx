type SimulationData = {
  synthetic: boolean;
  trials: number;
  seed: number;
  correlation: number;
  step_probabilities: number[];
  independent: {
    successes: number;
    probability: number;
    confidence_interval: number[];
  };
  correlated: {
    successes: number;
    probability: number;
    confidence_interval: number[];
  };
  difference_percentage_points: number;
};

export default function MonteCarloAnalytics({
  data,
}: {
  data: SimulationData;
}) {
  const percentage = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  const models = [
    {
      name: "Independent Model",
      description: "Exploit steps modeled independently",
      result: data.independent,
      color: "bg-blue-500",
    },
    {
      name: "Correlated Model",
      description: "Shared environmental risk factor",
      result: data.correlated,
      color: "bg-violet-500",
    },
  ];

  return (
    <section className="mt-10">
      <div className="mb-6">
        <h2 className="text-xl font-semibold">
          Monte Carlo Attack Simulation
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Synthetic attack-path probability analysis
        </p>
      </div>

      <div className="mb-5 grid gap-4 sm:grid-cols-3">
        {[
          ["Simulation Trials", data.trials.toLocaleString()],
          ["Random Seed", String(data.seed)],
          ["Correlation Parameter", String(data.correlation)],
        ].map(([label, value]) => (
          <div
            key={label}
            className="rounded-xl border border-slate-800 bg-slate-900 p-5"
          >
            <p className="text-sm text-slate-400">{label}</p>
            <p className="mt-2 text-2xl font-bold">{value}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        {models.map((model) => (
          <div
            key={model.name}
            className="rounded-xl border border-slate-800 bg-slate-900 p-6"
          >
            <h3 className="font-semibold">{model.name}</h3>
            <p className="mt-1 text-sm text-slate-400">
              {model.description}
            </p>

            <p className="mt-5 text-4xl font-bold">
              {percentage(model.result.probability)}
            </p>

            <div className="mt-5 h-3 overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full ${model.color}`}
                style={{
                  width: `${model.result.probability * 100}%`,
                }}
              />
            </div>

            <p className="mt-4 text-sm text-slate-400">
              95% confidence interval:{" "}
              {percentage(model.result.confidence_interval[0])}
              {" to "}
              {percentage(model.result.confidence_interval[1])}
            </p>

            <p className="mt-2 text-sm text-slate-500">
              {model.result.successes.toLocaleString()} successful trials
            </p>
          </div>
        ))}
      </div>

      <div className="mt-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <p className="text-sm text-slate-400">
          Correlated vs. Independent
        </p>
        <p className="mt-2 text-2xl font-bold text-violet-400">
          +{data.difference_percentage_points.toFixed(2)} percentage points
        </p>
        <p className="mt-2 text-xs text-slate-500">
          Demonstration only. Probabilities and correlation are assumed,
          not measured from live security scans.
        </p>
      </div>
    </section>
  );
}

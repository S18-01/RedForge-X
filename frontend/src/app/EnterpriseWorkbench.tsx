"use client";

import { useState } from "react";

type JsonObject = Record<string, unknown>;
const initialCloud = JSON.stringify({
  principals: [{ name: "demo-role", policies: [{ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }] }],
  kubernetes_objects: [], resources: []
}, null, 2);
const initialActions = JSON.stringify([
  { action_id: "restrict-iam", effort_hours: 3, estimated_risk_reduction_points: 14, depends_on: [] },
  { action_id: "rotate-credentials", effort_hours: 2, estimated_risk_reduction_points: 8, depends_on: ["restrict-iam"] },
  { action_id: "limit-ingress", effort_hours: 2, estimated_risk_reduction_points: 10, depends_on: [] }
], null, 2);

export default function EnterpriseWorkbench() {
  const [probabilities, setProbabilities] = useState("0.6, 0.5, 0.4");
  const [correlation, setCorrelation] = useState(0.35);
  const [trials, setTrials] = useState(5000);
  const [budget, setBudget] = useState(5);
  const [actions, setActions] = useState(initialActions);
  const [cloud, setCloud] = useState(initialCloud);
  const [results, setResults] = useState<Record<string, JsonObject>>({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  async function run(operation: string, body: unknown) {
    setBusy(operation); setError("");
    try {
      const response = await fetch(`/api/enterprise/${operation}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const data: JsonObject = await response.json();
      if (!response.ok) throw new Error(String(data.detail ?? `Request failed: ${response.status}`));
      setResults(previous => ({ ...previous, [operation]: data }));
    } catch (e) { setError(e instanceof Error ? e.message : "Request failed"); }
    finally { setBusy(""); }
  }

  const numberField = (label: string, value: number, set: (v: number) => void, min: number, max: number, step: number) => (
    <label className="flex flex-col gap-1 text-sm text-slate-300">{label}
      <input className="rounded border border-slate-600 bg-slate-950 p-2 text-white" type="number" min={min} max={max} step={step} value={value} onChange={e => set(Number(e.target.value))}/>
    </label>
  );
  const button = (label: string, operation: string, payload: () => unknown) => (
    <button className="rounded bg-red-600 px-4 py-2 font-semibold text-white hover:bg-red-500 disabled:opacity-50" disabled={Boolean(busy)} onClick={() => {
      try { run(operation, payload()); } catch (e) { setError(e instanceof Error ? e.message : "Invalid input"); }
    }}>{busy === operation ? "Running..." : label}</button>
  );
  const result = (operation: string) => results[operation] && (
    <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-slate-950 p-4 text-xs text-emerald-200">{JSON.stringify(results[operation], null, 2)}</pre>
  );
  const simulationPayload = () => {
    const parsed = probabilities.split(",").map(p => Number(p.trim()));
    if (!parsed.length || parsed.some(p => !Number.isFinite(p) || p < 0 || p > 1)) throw new Error("Probabilities must be between 0 and 1");
    return { probabilities: parsed, correlation, trials, seed: 42, delta: 0.1 };
  };
  return <section className="mt-10 space-y-6 rounded-xl border border-red-900 bg-slate-900 p-6">
    <div><p className="text-xs font-semibold tracking-widest text-red-400">ENTERPRISE WORKBENCH</p>
      <h2 className="mt-2 text-2xl font-bold">Cloud Risk & Decision Lab</h2>
      <p className="mt-2 text-sm text-slate-400">Offline inputs and hypothetical scenarios. Model estimates are not measured exploit rates or verified remediation outcomes.</p></div>
    {error && <p role="alert" className="rounded border border-amber-700 p-3 text-amber-300">{error}</p>}
    <div className="grid gap-5 lg:grid-cols-2">
      <div className="rounded-lg border border-slate-700 p-4"><h3 className="mb-3 font-semibold">Correlated attack simulation</h3>
        <label className="block text-sm text-slate-300">Step probabilities (comma separated)
          <input className="mt-1 w-full rounded border border-slate-600 bg-slate-950 p-2" value={probabilities} onChange={e => setProbabilities(e.target.value)}/></label>
        <div className="my-3 grid grid-cols-2 gap-3">{numberField("Latent correlation", correlation, setCorrelation, 0, 1, 0.05)}{numberField("Monte Carlo trials", trials, setTrials, 100, 100000, 100)}</div>
        <div className="flex flex-wrap gap-2">{button("Run simulation", "simulation", simulationPayload)}{button("Analyze sensitivity", "sensitivity", simulationPayload)}</div>
        {result("simulation")}{result("sensitivity")}
      </div>
      <div className="rounded-lg border border-slate-700 p-4"><h3 className="mb-3 font-semibold">Dependency-aware remediation optimization</h3>
        {numberField("Effort budget (hours)", budget, setBudget, 0, 10000, 1)}
        <label className="mt-3 block text-sm text-slate-300">Actions JSON
          <textarea className="mt-1 h-44 w-full rounded border border-slate-600 bg-slate-950 p-2 font-mono text-xs" value={actions} onChange={e => setActions(e.target.value)}/></label>
        {button("Optimize actions", "optimize", () => ({ actions: JSON.parse(actions), budget_hours: budget }))}
        {result("optimize")}
      </div>
      <div className="rounded-lg border border-slate-700 p-4 lg:col-span-2"><h3 className="mb-3 font-semibold">AWS IAM & Kubernetes RBAC static analysis</h3>
        <p className="mb-3 text-xs text-slate-400">Edit the example inventory JSON. No AWS credentials or live cluster access is used.</p>
        <textarea className="h-52 w-full rounded border border-slate-600 bg-slate-950 p-3 font-mono text-xs" value={cloud} onChange={e => setCloud(e.target.value)}/>
        <div className="mt-3">{button("Analyze cloud inventory", "cloud-inventory", () => JSON.parse(cloud))}</div>
        {result("cloud-inventory")}
      </div>
    </div>
  </section>;
}

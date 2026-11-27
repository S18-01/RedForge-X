"use client";

import { useState } from "react";
import { API_BASE } from "../lib/api";

type Result = {
  before: {
    reachable: boolean;
    correlated_probability: number;
  };
  after: {
    reachable: boolean;
    correlated_probability: number;
  };
  relative_risk_reduction: number;
};

const scenarios = [
  { label: "DMZ to Corporate | TCP 445", flow: 1, port: 445 },
  { label: "Corporate to Data | TCP 445", flow: 2, port: 445 },
  { label: "Internet to DMZ | TCP 443", flow: 0, port: 443 },
  { label: "Internet to DMZ | TCP 80", flow: 0, port: 80 },
];

export default function InteractiveFirewallRemediation() {
  const [selected, setSelected] = useState(0);
  const [result, setResult] = useState<Result | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function runSimulation() {
    setLoading(true);
    setError("");
    setResult(null);

    const scenario = scenarios[selected];

    try {
      const response = await fetch(
        `${API_BASE}/api/remediation/network/interactive?flow_index=${scenario.flow}&blocked_port=${scenario.port}`,
        { cache: "no-store" }
      );

      if (!response.ok) {
        throw new Error(`Simulation failed: HTTP ${response.status}`);
      }

      const data: Result = await response.json();
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setLoading(false);
    }
  }

  const percent = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-950 p-6 text-white">
      <h2 className="text-2xl font-bold">
        Interactive Firewall Remediation
      </h2>

      <p className="mt-2 text-sm text-slate-400">
        Select a network security control and simulate its impact
        on the modeled attack path.
      </p>

      <div className="mt-6 flex flex-col gap-4 md:flex-row">
        <select
          aria-label="Select firewall remediation scenario"
          value={selected}
          onChange={(event) => {
            setSelected(Number(event.target.value));
            setResult(null);
            setError("");
          }}
          className="flex-1 rounded-lg border border-slate-700 bg-slate-900 p-3 text-white"
        >
          {scenarios.map((scenario, index) => (
            <option key={index} value={index}>
              {scenario.label}
            </option>
          ))}
        </select>

        <button
          type="button"
          onClick={runSimulation}
          disabled={loading}
          className="rounded-lg bg-cyan-600 px-6 py-3 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
        >
          {loading ? "Simulating..." : "Run Simulation"}
        </button>
      </div>

      {error && (
        <p role="alert" className="mt-4 text-sm text-red-400">
          {error}
        </p>
      )}

      {result && (
        <div className="mt-6 grid gap-4 md:grid-cols-3">
          <div className="rounded-xl bg-slate-900 p-5">
            <p className="text-sm text-slate-400">Before</p>
            <p className="mt-2 text-2xl font-bold">
              {percent(result.before.correlated_probability)}
            </p>
          </div>

          <div className="rounded-xl bg-slate-900 p-5">
            <p className="text-sm text-slate-400">After</p>
            <p className="mt-2 text-2xl font-bold text-cyan-400">
              {percent(result.after.correlated_probability)}
            </p>
            <p className="mt-2 text-sm text-slate-400">
              {result.after.reachable ? "Path reachable" : "Path blocked"}
            </p>
          </div>

          <div className="rounded-xl bg-slate-900 p-5">
            <p className="text-sm text-slate-400">Relative Risk Reduction</p>
            <p className="mt-2 text-2xl font-bold text-emerald-400">
              {percent(result.relative_risk_reduction)}
            </p>
          </div>
        </div>
      )}

      <p className="mt-5 text-xs text-slate-500">
        Synthetic scenario. Simulations do not modify real firewall rules.
        Results apply only to the selected modeled attack path.
      </p>
    </section>
  );
}

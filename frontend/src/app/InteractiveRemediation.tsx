"use client";

import { useState } from "react";

export default function InteractiveRemediation() {
  const [patchedProbability, setPatchedProbability] = useState(0.2);

  const baseline = 0.6 * 0.5 * 0.4;
  const remediated = 0.6 * patchedProbability * 0.4;
  const reduction = baseline > 0
    ? (baseline - remediated) / baseline
    : 0;

  const percent = (value: number) =>
    `${(value * 100).toFixed(2)}%`;

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-950 p-6 text-white">
      <h2 className="text-2xl font-bold">
        Interactive Remediation Simulator
      </h2>

      <p className="mt-2 text-sm text-slate-400">
        Adjust the remaining exploit success probability
        after patching the second attack step.
      </p>

      <div className="mt-6">
        <label htmlFor="patch-slider" className="block text-sm">
          Remaining Exploit Probability: {percent(patchedProbability)}
        </label>

        <input
          id="patch-slider"
          type="range"
          min="0"
          max="0.5"
          step="0.01"
          value={patchedProbability}
          onChange={(event) =>
            setPatchedProbability(Number(event.target.value))
          }
          className="mt-3 w-full accent-cyan-500"
        />
      </div>

      <div className="mt-6 grid gap-4 md:grid-cols-3">
        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">Baseline Attack Risk</p>
          <p className="mt-2 text-2xl font-bold">{percent(baseline)}</p>
        </div>

        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">After Remediation</p>
          <p className="mt-2 text-2xl font-bold text-cyan-400">
            {percent(remediated)}
          </p>
        </div>

        <div className="rounded-xl bg-slate-900 p-5">
          <p className="text-sm text-slate-400">Relative Risk Reduction</p>
          <p className="mt-2 text-2xl font-bold text-emerald-400">
            {percent(reduction)}
          </p>
        </div>
      </div>

      <p className="mt-5 text-xs text-slate-500">
        Synthetic independent-step probability model.
        Calculated analytically, not via Monte Carlo.
      </p>
    </section>
  );
}

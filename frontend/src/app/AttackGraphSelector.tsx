"use client";

import dynamic from "next/dynamic";
import { useState } from "react";
import type { MapFix } from "./FixMap3D";

const AttackGraphView = dynamic(() => import("./AttackGraphView"), {
  ssr: false,
  loading: () => (
    <div className="grid h-[620px] place-items-center rounded-xl border border-slate-800 bg-slate-950 text-sm text-slate-500">
      Loading 3D graph...
    </div>
  ),
});

const FixMap3D = dynamic(() => import("./FixMap3D"), {
  ssr: false,
  loading: () => (
    <div className="grid h-[560px] place-items-center rounded-xl border border-slate-800 bg-slate-950 text-sm text-slate-500">
      Loading 3D map...
    </div>
  ),
});

type GraphData = {
  node_count: number;
  edge_count: number;
  nodes: {
    id: string;
    label: string;
    node_type: string;
    severity: string | null;
  }[];
  edges: {
    source: string;
    target: string;
    relationship: string;
  }[];
};

type Props = {
  liveGraph: GraphData;
  demoGraph: GraphData;
  liveError?: string | null;
  fixes?: MapFix[];
};

type Mode = "fixmap" | "live" | "demo";

const MODES: { id: Mode; label: string }[] = [
  { id: "fixmap", label: "Fix map" },
  { id: "live", label: "Findings map" },
  { id: "demo", label: "Demo scenario" },
];

const SUBTITLE: Record<Mode, string> = {
  fixmap: "Which fixes clear the most risk, and which CVEs each one removes.",
  live: "From what you scanned to how an attacker could use it, left to right. Highest-severity findings first.",
  demo: "A made-up example network, to show how paths connect. Not your data.",
};

export default function AttackGraphSelector({ liveGraph, demoGraph, liveError = null, fixes = [] }: Props) {
  const [mode, setMode] = useState<Mode>("fixmap");
  const graph = mode === "demo" ? demoGraph : liveGraph;

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold">{mode === "fixmap" ? "Fix map" : "Attack graph"}</h2>
          <p className="mt-1 text-sm text-slate-400">
            {SUBTITLE[mode]}
            {mode !== "fixmap" &&
              ` ${graph.node_count.toLocaleString()} nodes, ${graph.edge_count.toLocaleString()} relationships.`}
          </p>
        </div>

        <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-1">
          {MODES.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setMode(item.id)}
              className={`rounded-md px-4 py-1.5 text-sm ${
                mode === item.id ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {mode === "live" && liveError && (
        <p className="rounded-lg border border-amber-700 bg-amber-950 p-3 text-sm text-amber-200">
          The live attack graph could not be loaded: {liveError}
        </p>
      )}

      {mode === "fixmap" ? (
        fixes.length > 0 ? (
          <FixMap3D fixes={fixes} />
        ) : (
          <p className="rounded-lg border border-slate-800 bg-slate-950 p-6 text-sm text-slate-400">
            No fix plan is available yet. Import a scan, or check that the API is running.
          </p>
        )
      ) : (
        <AttackGraphView key={mode} nodes={graph.nodes} edges={graph.edges} />
      )}
    </section>
  );
}

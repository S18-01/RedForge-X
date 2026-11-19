"use client";

import { useState } from "react";
import AttackGraphView from "./AttackGraphView";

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
};

export default function AttackGraphSelector({
  liveGraph,
  demoGraph,
}: Props) {
  const [mode, setMode] = useState<"live" | "demo">("live");

  const graph = mode === "live" ? liveGraph : demoGraph;

  return (
    <section className="mt-10">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold">Attack Graph</h2>
          <p className="mt-1 text-sm text-slate-400">
            Explore hosts, vulnerabilities, and potential attack techniques
          </p>
        </div>

        <div className="flex rounded-lg border border-slate-700 bg-slate-900 p-1">
          <button
            type="button"
            onClick={() => setMode("live")}
            className={`rounded-md px-4 py-2 text-sm ${
              mode === "live"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Live Data
          </button>

          <button
            type="button"
            onClick={() => setMode("demo")}
            className={`rounded-md px-4 py-2 text-sm ${
              mode === "demo"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Demo Scenario
          </button>
        </div>
      </div>

      <div className="mb-4 flex flex-wrap gap-5 text-sm text-slate-400">
        <span>Nodes: {graph.node_count}</span>
        <span>Relationships: {graph.edge_count}</span>
        <span>{mode === "demo" ? "Synthetic demonstration" : "Database findings"}</span>
      </div>

      <AttackGraphView
        key={mode}
        nodes={graph.nodes}
        edges={graph.edges}
      />
    </section>
  );
}

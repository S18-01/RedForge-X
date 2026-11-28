"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import GraphControls from "./GraphControls";
import ForceGraph3D, { type ForceGraphMethods } from "react-force-graph-3d";
import SpriteText from "three-spritetext";

type GraphNode = {
  id: string;
  label: string;
  node_type: string;
  severity: string | null;
};

type GraphEdge = {
  source: string;
  target: string;
  relationship: string;
};

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
};

type VNode = GraphNode & { fx?: number; fy?: number; fz?: number };
type VLink = { source: string; target: string; relationship: string };
type Spinnable = { autoRotate?: boolean; autoRotateSpeed?: number };

// Half the width and height of the scene (labels included), in scene units. The camera
// distance is calculated from these. Raise FIT_MARGIN for more empty space, lower it for a
// tighter fit.
const FIT_HALF_W = 290;
const FIT_HALF_H = 230;
const FIT_MARGIN = 1.15;

const COLORS: Record<string, string> = {
  host: "#3b82f6",
  service: "#06b6d4",
  technique: "#a855f7",
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
  informational: "#94a3b8",
};

const WEIGHT: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 };
const COLUMN_X: Record<string, number> = { host: -230, service: -80, vulnerability: 70, technique: 230 };
const COLUMN_TITLE: Record<string, string> = {
  host: "WHAT YOU SCANNED",
  service: "WHAT IS EXPOSED",
  vulnerability: "WHAT IS WRONG",
  technique: "HOW AN ATTACKER USES IT",
};

const LEGEND: [string, string][] = [
  ["Asset", COLORS.host],
  ["Service", COLORS.service],
  ["Critical", COLORS.critical],
  ["High", COLORS.high],
  ["Medium", COLORS.medium],
  ["Low", COLORS.low],
  ["Attacker technique", COLORS.technique],
];

function colorOf(node: VNode) {
  return COLORS[node.severity ?? ""] ?? COLORS[node.node_type] ?? "#64748b";
}

function sizeOf(node: VNode) {
  if (node.node_type === "header") return 0.1;
  if (node.node_type === "host") return 12;
  if (node.node_type === "vulnerability") return 3 + (WEIGHT[node.severity ?? ""] ?? 1) * 1.2;
  return 7;
}

function trim(text: string, max: number) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

// Scanner text is untrusted: escape it before it goes into a tooltip.
function escapeHtml(text: string) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function stack(items: VNode[], x: number) {
  const count = items.length;
  items.forEach((node, index) => {
    node.fx = x;
    node.fy = ((count - 1) / 2 - index) * 36;
    node.fz = ((index % 3) - 1) * 28;
  });
}

export default function AttackGraphView({ nodes, edges }: Props) {
  const [minSeverity, setMinSeverity] = useState("high");
  const [limit, setLimit] = useState(25);
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [spin, setSpin] = useState(true);
  const [ready, setReady] = useState(false);
  const [size, setSize] = useState({ width: 800, height: 620 });
  const box = useRef<HTMLDivElement>(null);
  const fg = useRef<ForceGraphMethods<VNode, VLink> | undefined>(undefined);
  const fittedFor = useRef<unknown>(null);

  useEffect(() => {
    const element = box.current;
    if (!element) return;
    const observer = new ResizeObserver((entries) => {
      const width = Math.floor(entries[0].contentRect.width);
      if (width > 0) setSize({ width, height: 620 });
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const { graph, totalVulns, shownVulns } = useMemo(() => {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const minWeight = WEIGHT[minSeverity] ?? 1;
    const allVulns = nodes.filter((n) => n.node_type === "vulnerability");
    const vulns = allVulns
      .filter((n) => (WEIGHT[n.severity ?? ""] ?? 1) >= minWeight)
      .sort((a, b) => (WEIGHT[b.severity ?? ""] ?? 1) - (WEIGHT[a.severity ?? ""] ?? 1))
      .slice(0, limit);

    const keep = new Set(vulns.map((v) => v.id));
    for (const e of edges) {
      if (keep.has(e.source) && byId.get(e.target)?.node_type === "technique") keep.add(e.target);
    }
    for (let pass = 0; pass < 3; pass++) {
      for (const e of edges) {
        const parent = byId.get(e.source)?.node_type;
        if (keep.has(e.target) && (parent === "service" || parent === "host")) keep.add(e.source);
      }
    }

    const kept: VNode[] = nodes.filter((n) => keep.has(n.id)).map((n) => ({ ...n }));
    const byType = (type: string) => kept.filter((n) => n.node_type === type);

    stack(byType("host"), COLUMN_X.host);
    stack(byType("service"), COLUMN_X.service);
    stack(byType("technique"), COLUMN_X.technique);

    const ringNodes = byType("vulnerability");
    const radius = Math.min(45 + ringNodes.length * 5, 150);
    ringNodes.forEach((node, index) => {
      const theta = (index * 2 * Math.PI) / Math.max(ringNodes.length, 1);
      node.fx = COLUMN_X.vulnerability;
      node.fy = radius * Math.sin(theta);
      node.fz = radius * Math.cos(theta);
    });

    const headers: VNode[] = Object.keys(COLUMN_X)
      .filter((type) => kept.some((n) => n.node_type === type))
      .map((type) => ({
        id: `header:${type}`,
        label: COLUMN_TITLE[type],
        node_type: "header",
        severity: null,
        fx: COLUMN_X[type],
        fy: 210,
        fz: 0,
      }));

    const links: VLink[] = edges
      .filter((e) => keep.has(e.source) && keep.has(e.target))
      .map((e) => ({ source: e.source, target: e.target, relationship: e.relationship }));

    return {
      graph: { nodes: [...kept, ...headers], links },
      totalVulns: allVulns.length,
      shownVulns: vulns.length,
    };
  }, [nodes, edges, minSeverity, limit]);

  useEffect(() => {
    const controls = fg.current?.controls() as Spinnable | undefined;
    if (controls) {
      controls.autoRotate = spin && selected === null;
      controls.autoRotateSpeed = 0.9;
    }
  }, [selected, graph, spin]);

  function zoom(factor: number) {
    const position = fg.current?.camera().position;
    if (!position) return;
    const distance = Math.hypot(position.x, position.y, position.z) || 1;
    const next = Math.min(Math.max(distance * factor, 60), 1600) / distance;
    fg.current?.cameraPosition(
      { x: position.x * next, y: position.y * next, z: position.z * next },
    );
  }

  function fitView() {
    const width = box.current?.clientWidth ?? 800;
    const height = box.current?.clientHeight ?? 600;
    const aspect = Math.max(width / height, 0.5);
    const tan = Math.tan((50 / 2) * (Math.PI / 180)); // the library's camera has a 50 degree view
    const distance = Math.max(FIT_HALF_H / tan, FIT_HALF_W / (tan * aspect)) * FIT_MARGIN;
    fg.current?.cameraPosition({ x: 0, y: 0, z: distance }, { x: 0, y: 0, z: 0 });
  }

  function resetView() {
    fitView();
  }


  function labelOf(node: VNode) {
    if (node.node_type === "header") return new SpriteText(node.label, 9, "#94a3b8");
    const radius = Math.cbrt(sizeOf(node)) * 4;
    const heights: Record<string, number> = { host: 8, service: 6, vulnerability: 4.6, technique: 6 };
    const max = node.node_type === "vulnerability" ? 34 : 26;
    const sprite = new SpriteText(trim(node.label, max), heights[node.node_type] ?? 3, "#e2e8f0");
    sprite.backgroundColor = "rgba(11, 17, 32, 0.78)";
    sprite.padding = 1;
    sprite.borderRadius = 2;
    sprite.position.set(0, radius + 4, 0);
    return sprite;
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-3 text-sm">
          <label className="flex items-center gap-2 text-slate-400">
            Severity at least
            <select
              value={minSeverity}
              onChange={(event) => {
                if (event.target.value !== minSeverity) setReady(false);
                setMinSeverity(event.target.value);
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">All</option>
            </select>
          </label>
          <label className="flex items-center gap-2 text-slate-400">
            Show up to
            <select
              value={limit}
              onChange={(event) => {
                if (Number(event.target.value) !== limit) setReady(false);
                setLimit(Number(event.target.value));
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
            >
              {[10, 25, 60].map((n) => (
                <option key={n} value={n}>
                  {n} findings
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="text-xs text-slate-500">
          Showing {shownVulns.toLocaleString()} of {totalVulns.toLocaleString()} findings, highest severity first
        </p>
      </div>

      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
        {LEGEND.map(([name, color]) => (
          <span key={name} className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: color }} />
            {name}
          </span>
        ))}
      </div>

      <div
        ref={box}
        className="relative h-[620px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950"
      >
        {graph.nodes.length === 0 ? (
          <p className="p-6 text-sm text-slate-400">
            No findings match this filter. Lower the severity threshold.
          </p>
        ) : (
          <div className={ready ? "opacity-100 transition-opacity duration-300" : "opacity-0"}>
          <ForceGraph3D
            ref={fg}
            controlType="orbit"
            width={size.width}
            height={size.height}
            graphData={graph}
            backgroundColor="#0b1120"
            nodeLabel={(node) =>
              node.node_type === "header" ? "" : `${escapeHtml(node.node_type)}: ${escapeHtml(node.label)}`
            }
            nodeColor={(node) => colorOf(node)}
            nodeVal={(node) => sizeOf(node)}
            nodeRelSize={4}
            nodeOpacity={0.95}
            nodeResolution={16}
            nodeThreeObject={(node) => labelOf(node)}
            nodeThreeObjectExtend={(node) => node.node_type !== "header"}
            linkColor={() => "#64748b"}
            linkOpacity={0.5}
            linkWidth={0.6}
            linkDirectionalArrowLength={3.5}
            linkDirectionalArrowRelPos={1}
            linkDirectionalParticles={1}
            linkDirectionalParticleWidth={1.6}
            linkDirectionalParticleSpeed={0.006}
            onNodeClick={(node) => (node.node_type === "header" ? null : setSelected(node))}
            onBackgroundClick={() => setSelected(null)}
            warmupTicks={1}
            cooldownTicks={40}
            onEngineTick={() => {
              if (fittedFor.current !== graph) {
                fittedFor.current = graph;
                fitView();
                window.setTimeout(() => {
                  fitView();
                  setReady(true);
                }, 350);
              }
            }}
          />
          </div>
        )}

        {graph.nodes.length > 0 && !ready && (
          <p className="pointer-events-none absolute inset-0 grid place-items-center text-sm text-slate-500">
            Preparing 3D view...
          </p>
        )}

        {selected && (
          <div className="absolute bottom-3 left-3 max-w-md rounded-lg border border-slate-700 bg-slate-900/95 p-3 text-xs shadow-lg">
            <p className="font-semibold capitalize text-slate-200">
              {selected.node_type}
              {selected.severity ? ` · ${selected.severity}` : ""}
            </p>
            <p className="mt-1 break-words text-slate-300">{selected.label}</p>
          </div>
        )}

        <GraphControls
          onZoomIn={() => zoom(0.75)}
          onZoomOut={() => zoom(1.33)}
          onReset={resetView}
          spinning={spin && selected === null}
          onToggleSpin={() => setSpin((value) => !value)}
        />

        <p className="pointer-events-none absolute right-3 top-3 max-w-xs rounded bg-slate-900/85 px-2 py-1.5 text-[11px] leading-snug text-slate-300">
          Read left to right. The scene turns slowly; drag to take control, scroll to zoom, click a
          node for details (this pauses the turning).
        </p>
      </div>
    </div>
  );
}

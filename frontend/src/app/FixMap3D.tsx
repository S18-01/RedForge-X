"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import GraphControls from "./GraphControls";
import ForceGraph3D, { type ForceGraphMethods } from "react-force-graph-3d";
import SpriteText from "three-spritetext";

export type MapFix = {
  rank: number;
  title: string;
  kind: string;
  where: string[];
  finding_count: number;
  cves: string[];
  share_of_total_risk: number;
};

type MapNode = {
  id: string;
  kind: "asset" | "fix" | "cve";
  label: string;
  rank?: number;
  share?: number;
  count?: number;
  x?: number;
  y?: number;
  z?: number;
  fx?: number;
  fy?: number;
  fz?: number;
};

type MapLink = { source: string; target: string };

const REL_SIZE = 3;
const SPHERE_RADIUS = 135;
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

type Spinnable = { autoRotate?: boolean; autoRotateSpeed?: number };

// Half the width and height of the scene (labels included), in scene units. The camera
// distance is calculated from these. Raise FIT_MARGIN for more empty space, lower it for a
// tighter fit.
const FIT_HALF_W = 175;
const FIT_HALF_H = 175;
const FIT_MARGIN = 1.15;

function escapeHtml(text: string) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fixColor(rank: number, total: number) {
  const hue = 2 + ((rank - 1) / Math.max(total - 1, 1)) * 42;
  return `hsl(${hue}, 85%, 55%)`;
}

// "Upgrade 11 related packages (php7.0, php7.0-gd, ...) in image" -> "php7.0 +10 related"
function shortTitle(title: string) {
  const text = title.replace(/\s*\(some issues have no fix yet\)/i, "");
  const group = text.match(/^Upgrade (\d+) related packages \(([^)]*)\)/i);
  if (group) {
    const names = group[2].split(",").map((s) => s.trim()).filter((n) => n && n !== "...");
    return `${names[0] ?? "packages"} +${Number(group[1]) - 1} related`;
  }
  const single = text.match(/^Upgrade (\S+)/i);
  return single ? single[1] : text.slice(0, 30);
}

function trim(text: string, max: number) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export default function FixMap3D({ fixes }: { fixes: MapFix[] }) {
  const [selected, setSelected] = useState<number | null>(null);
  const [spin, setSpin] = useState(true);
  const [ready, setReady] = useState(false);
  const [size, setSize] = useState({ width: 700, height: 560 });
  const box = useRef<HTMLDivElement>(null);
  const fg = useRef<ForceGraphMethods<MapNode, MapLink> | undefined>(undefined);
  const fittedFor = useRef<unknown>(null);
  const total = fixes.length;

  useEffect(() => {
    const element = box.current;
    if (!element) return;
    const observer = new ResizeObserver((entries) => {
      const width = Math.floor(entries[0].contentRect.width);
      if (width > 0) setSize({ width, height: 560 });
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // Asset and fix nodes are created once and pinned: fixes sit on a ring in rank order
  // (#1 at the top, then clockwise), so nothing overlaps and the layout never changes.
  const base = useMemo(() => {
    const nodes: MapNode[] = [];
    const links: MapLink[] = [];
    const assetNames = Array.from(new Set(fixes.map((f) => f.where[0] ?? "unknown asset")));
    assetNames.forEach((name, index) => {
      nodes.push({
        id: `asset:${name}`,
        kind: "asset",
        label: name,
        fx: 0,
        fy: ((assetNames.length - 1) / 2 - index) * 36,
        fz: 0,
      });
    });
    fixes.forEach((fix, index) => {
      const count = Math.max(fixes.length, 1);
      const height = 0.9 - (1.8 * (index + 0.5)) / count; // #1 near the top, spiralling down
      const ring = Math.sqrt(1 - height * height);
      const theta = index * GOLDEN_ANGLE;
      const fixId = `fix:${fix.rank}`;
      nodes.push({
        id: fixId,
        kind: "fix",
        label: fix.title,
        rank: fix.rank,
        share: fix.share_of_total_risk,
        count: fix.finding_count,
        fx: SPHERE_RADIUS * ring * Math.cos(theta),
        fy: SPHERE_RADIUS * height,
        fz: SPHERE_RADIUS * ring * Math.sin(theta),
      });
      links.push({ source: `asset:${fix.where[0] ?? "unknown asset"}`, target: fixId });
    });
    return { nodes, links };
  }, [fixes]);

  const graph = useMemo(() => {
    if (selected === null) return { nodes: base.nodes, links: base.links };
    const fix = fixes.find((f) => f.rank === selected);
    const parent = base.nodes.find((n) => n.id === `fix:${selected}`);
    if (!fix || !parent) return { nodes: base.nodes, links: base.links };
    const cveNodes: MapNode[] = fix.cves.slice(0, 8).map((cve) => ({
      id: `cve:${selected}:${cve}`,
      kind: "cve",
      label: cve,
      rank: selected,
      x: parent.fx,
      y: parent.fy,
      z: parent.fz,
    }));
    return {
      nodes: [...base.nodes, ...cveNodes],
      links: [...base.links, ...cveNodes.map((n) => ({ source: `fix:${selected}`, target: n.id }))],
    };
  }, [base, selected, fixes]);

  useEffect(() => {
    const controls = fg.current?.controls() as Spinnable | undefined;
    if (controls) {
      controls.autoRotate = spin && selected === null;
      controls.autoRotateSpeed = 1.1;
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


  function colorOf(node: MapNode) {
    if (node.kind === "asset") return "#3b82f6";
    if (node.kind === "cve") return "#e2e8f0";
    if (selected !== null && node.rank !== selected) return "#334155";
    return fixColor(node.rank ?? 1, total);
  }

  function sizeOf(node: MapNode) {
    if (node.kind === "asset") return 14;
    if (node.kind === "fix") return 8 + (node.share ?? 0) * 160;
    return 2;
  }

  function labelOf(node: MapNode) {
    const radius = Math.cbrt(sizeOf(node)) * REL_SIZE;
    let sprite: SpriteText;
    if (node.kind === "asset") {
      sprite = new SpriteText(trim(node.label, 30), 8, "#bfdbfe");
    } else if (node.kind === "fix") {
      const dimmed = selected !== null && node.rank !== selected;
      sprite = new SpriteText(`#${node.rank} ${trim(shortTitle(node.label), 28)}`, 7, dimmed ? "#64748b" : "#ffffff");
    } else {
      sprite = new SpriteText(node.label, 4.2, "#cbd5e1");
    }
    sprite.backgroundColor = "rgba(11, 17, 32, 0.78)";
    sprite.padding = 1.2;
    sprite.borderRadius = 2;
    sprite.position.set(0, radius + (node.kind === "cve" ? 3 : 6), 0);
    // Draw labels in front of the spheres so a label is never hidden behind another fix.
    sprite.material.depthTest = false;
    sprite.material.depthWrite = false;
    sprite.renderOrder = 10;
    return sprite;
  }

  const active = fixes.find((f) => f.rank === selected) ?? null;

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div
        ref={box}
        className="relative h-[560px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950"
      >
        <div className={ready ? "opacity-100 transition-opacity duration-300" : "opacity-0"}>
        <ForceGraph3D
          ref={fg}
          controlType="orbit"
          width={size.width}
          height={size.height}
          graphData={graph}
          backgroundColor="#0b1120"
          nodeLabel={(node) =>
            node.kind === "fix"
              ? `#${node.rank} ${escapeHtml(node.label)}<br/>${((node.share ?? 0) * 100).toFixed(1)}% of risk, ${node.count} findings`
              : escapeHtml(node.label)
          }
          nodeColor={(node) => colorOf(node)}
          nodeVal={(node) => sizeOf(node)}
          nodeRelSize={REL_SIZE}
          nodeOpacity={0.95}
          nodeResolution={20}
          nodeThreeObject={(node) => labelOf(node)}
          nodeThreeObjectExtend
          linkColor={() => "#475569"}
          linkOpacity={0.6}
          linkWidth={0.6}
          onNodeClick={(node) => setSelected(node.kind === "asset" ? null : (node.rank ?? null))}
          onBackgroundClick={() => setSelected(null)}
          warmupTicks={30}
          cooldownTicks={100}
          onEngineTick={() => {
            if (fittedFor.current !== base) {
              fittedFor.current = base;
              fitView();
              window.setTimeout(() => {
                fitView();
                setReady(true);
              }, 350);
            }
          }}
        />
        </div>
        {!ready && (
          <p className="pointer-events-none absolute inset-0 grid place-items-center text-sm text-slate-500">
            Preparing 3D view...
          </p>
        )}
        <GraphControls
          onZoomIn={() => zoom(0.75)}
          onZoomOut={() => zoom(1.33)}
          onReset={resetView}
          spinning={spin && selected === null}
          onToggleSpin={() => setSpin((value) => !value)}
        />

        <p className="pointer-events-none absolute left-3 top-3 max-w-xs rounded bg-slate-900/85 px-2 py-1.5 text-[11px] leading-snug text-slate-300">
          The scene turns slowly. Fixes spiral down from the top in the order to do them; a bigger
          sphere removes more risk. Click a fix to pause and see the CVEs it clears.
        </p>
      </div>

      <aside className="max-h-[560px] overflow-y-auto rounded-xl border border-slate-800 bg-slate-950 p-3">
        <p className="px-1 pb-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
          Fixes, in order
        </p>
        <ol className="space-y-1">
          {fixes.map((fix) => (
            <li key={fix.rank}>
              <button
                type="button"
                onClick={() => setSelected(selected === fix.rank ? null : fix.rank)}
                className={`w-full rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                  selected === fix.rank ? "bg-slate-800 ring-1 ring-slate-600" : "hover:bg-slate-900"
                }`}
              >
                <span className="flex items-start gap-2">
                  <span
                    className="mt-0.5 h-2.5 w-2.5 shrink-0 rounded-full"
                    style={{ background: fixColor(fix.rank, total) }}
                  />
                  <span className="min-w-0">
                    <span className="block text-slate-200">
                      {fix.rank}. {fix.title}
                    </span>
                    <span className="mt-0.5 block text-slate-500">
                      {(fix.share_of_total_risk * 100).toFixed(1)}% of risk · {fix.finding_count} findings
                    </span>
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ol>
        {active && (
          <p className="mt-3 border-t border-slate-800 px-1 pt-3 text-xs text-slate-400">
            Fix #{active.rank} clears {active.finding_count} findings
            {active.cves.length > 0 ? `, including ${active.cves.slice(0, 3).join(", ")}` : ""}.
          </p>
        )}
      </aside>
    </div>
  );
}

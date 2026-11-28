"use client";

import dynamic from "next/dynamic";
import { useState } from "react";
import type { TowerFix } from "./FixTowersScene";

const Scene = dynamic(() => import("./FixTowersScene"), {
  ssr: false,
  loading: () => <div className="h-full w-full animate-pulse bg-slate-950" />,
});

export default function FixTowers({ fixes }: { fixes: TowerFix[] }) {
  const [hovered, setHovered] = useState<number | null>(null);
  const active = fixes.find((f) => f.rank === hovered);

  return (
    <div className="mt-6 overflow-hidden rounded-lg border border-slate-800">
      <div className="h-72 w-full" aria-hidden="true">
        <Scene fixes={fixes} hovered={hovered} onHover={setHovered} />
      </div>
      <p className="border-t border-slate-800 bg-slate-950 px-4 py-2 text-xs text-slate-400">
        {active
          ? `#${active.rank} ${active.title}: ${(active.share * 100).toFixed(1)}% of total risk, ${active.findings} findings`
          : "Tower height = share of total risk removed by that fix. Hover a tower for details."}
      </p>
    </div>
  );
}

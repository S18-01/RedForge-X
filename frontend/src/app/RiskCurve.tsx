import { API_BASE, serverAuthHeaders } from "../lib/api";

type Fix = {
  rank: number;
  title: string;
  effort_hours: number;
  share_of_total_risk: number;
  finding_count: number;
};

async function loadFixes(): Promise<Fix[]> {
  try {
    const response = await fetch(`${API_BASE}/api/fix-plan?top=20`, {
      cache: "no-store",
      headers: serverAuthHeaders(),
    });
    if (!response.ok) return [];
    const plan = (await response.json()) as { fixes?: Fix[] };
    return plan.fixes ?? [];
  } catch {
    return [];
  }
}

export default async function RiskCurve() {
  const fixes = await loadFixes();
  if (fixes.length < 2) return null;

  const points: { rank: number; title: string; hours: number; share: number }[] = [];
  for (const fix of fixes) {
    const prev = points[points.length - 1];
    points.push({
      rank: fix.rank,
      title: fix.title,
      hours: (prev?.hours ?? 0) + fix.effort_hours,
      share: (prev?.share ?? 0) + fix.share_of_total_risk,
    });
  }

  const last = points[points.length - 1];
  const five = points[Math.min(4, points.length - 1)];

  const W = 760;
  const H = 300;
  const L = 56;
  const R = 20;
  const T = 16;
  const B = 46;
  const maxHours = Math.max(last.hours, 0.1);
  const maxShare = Math.min(1, Math.max(Math.ceil(last.share * 10) / 10, 0.1));
  const x = (value: number) => L + (value / maxHours) * (W - L - R);
  const y = (value: number) => T + (1 - value / maxShare) * (H - T - B);

  const line = ["M", x(0), y(0), ...points.flatMap((p) => ["L", x(p.hours), y(p.share)])].join(" ");
  const area = `${line} L ${x(last.hours)} ${y(0)} Z`;
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((t) => t * maxShare);
  const xTicks = [0, 0.25, 0.5, 0.75, 1].map((t) => t * maxHours);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
        Why this order matters
      </p>
      <h2 className="mt-2 text-xl font-semibold leading-snug md:text-2xl">
        Fix the top {five.rank} things (about {Math.round(five.hours)} hours of work) and you remove{" "}
        <span className="text-red-400">{Math.round(five.share * 100)}% of total risk</span>.
      </h2>
      <p className="mt-2 text-sm text-slate-400">
        Each dot is one fix, in the recommended order. Moving right means more work; moving up means
        more risk gone. The curve flattens because later fixes give less back.
      </p>

      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label="Chart of cumulative risk removed against estimated hours of work, one point per fix"
        className="mx-auto mt-3 h-auto max-h-64 w-full"
      >
        <defs>
          <linearGradient id="risk-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#ef4444" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#ef4444" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {yTicks.map((tick) => (
          <g key={`y${tick}`}>
            <line x1={L} x2={W - R} y1={y(tick)} y2={y(tick)} className="stroke-slate-800" />
            <text x={L - 8} y={y(tick) + 4} textAnchor="end" className="fill-slate-400 text-[11px]">
              {Math.round(tick * 100)}%
            </text>
          </g>
        ))}
        {xTicks.map((tick) => (
          <text key={`x${tick}`} x={x(tick)} y={H - 24} textAnchor="middle" className="fill-slate-400 text-[11px]">
            {Math.round(tick)} h
          </text>
        ))}
        <text x={(L + W - R) / 2} y={H - 6} textAnchor="middle" className="fill-slate-500 text-[11px]">
          Estimated hours of work (cumulative)
        </text>
        <text x={14} y={(T + H - B) / 2} textAnchor="middle" transform={`rotate(-90 14 ${(T + H - B) / 2})`} className="fill-slate-500 text-[11px]">
          Risk removed
        </text>

        <path d={area} fill="url(#risk-area)" />
        <path d={line} fill="none" strokeWidth="2.5" className="stroke-red-400" strokeLinejoin="round" />

        {points.map((p) => (
          <g key={p.rank}>
            <circle cx={x(p.hours)} cy={y(p.share)} r={p.rank <= 5 ? 5 : 3} className="fill-red-400 stroke-slate-900" strokeWidth="1.5">
              <title>{`#${p.rank} ${p.title}: ${Math.round(p.share * 100)}% of risk removed after ~${p.hours.toFixed(1)} h`}</title>
            </circle>
            {p.rank <= 5 && (
              <text x={x(p.hours)} y={y(p.share) - 11} textAnchor="middle" className="fill-slate-200 text-[11px] font-semibold">
                {p.rank}
              </text>
            )}
          </g>
        ))}
      </svg>

      <p className="mt-2 text-xs text-slate-500">
        Effort hours are rough estimates, not measurements. Hover a dot to see which fix it is.
      </p>
    </section>
  );
}

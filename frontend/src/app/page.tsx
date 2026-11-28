import AppShell, { type ShellTab } from "./AppShell";
import FixPlan from "./FixPlan";
import RiskCurve from "./RiskCurve";
import ThreatAlerts, { type AlertData } from "./ThreatAlerts";
import MissionControl from "./MissionControl";
import EnterpriseWorkbench from "./EnterpriseWorkbench";
import { connection } from "next/server";
import ScannerUpload from "./ScannerUpload";
import CorrelatedFindingsTable from "./CorrelatedFindingsTable";
import AttackSurfaceTriage from "./AttackSurfaceTriage";
import RemediationIntelligence from "./RemediationIntelligence";
import NetworkRemediationImpact from "./NetworkRemediationImpact";
import InteractiveFirewallRemediation from "./InteractiveFirewallRemediation";
import { Suspense } from "react";

import AttackGraphSelector from "./AttackGraphSelector";
import MonteCarloAnalytics from "./MonteCarloAnalytics";
import InteractiveRemediation from "./InteractiveRemediation";
import RemediationAnalytics, {
  type RemediationData,
} from "./RemediationAnalytics";

import NetworkSecurityAnalytics, {
  type NetworkSimulationData,
} from "./NetworkSecurityAnalytics";
import { API_BASE, serverAuthHeaders } from "../lib/api";
import type { MapFix } from "./FixMap3D";

type AttackGraphResponse = {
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


type SimulationResponse = {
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

async function getNetworkSimulation(): Promise<NetworkSimulationData> {
  const response = await fetch(
    `${API_BASE}/api/network-simulation`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch network simulation");
  }

  return response.json();
}


async function getRemediationSimulation(): Promise<RemediationData> {
  const response = await fetch(
    `${API_BASE}/api/remediation/what-if`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch remediation simulation");
  }

  return response.json();
}

async function getDemoSimulation(): Promise<SimulationResponse> {
  const response = await fetch(
    `${API_BASE}/api/demo-simulation`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch Monte Carlo simulation");
  }

  return response.json();
}

async function getMapFixes(): Promise<MapFix[]> {
  try {
    const response = await fetch(`${API_BASE}/api/fix-plan?top=12`, {
      cache: "no-store",
      headers: serverAuthHeaders(),
    });
    if (!response.ok) return [];
    const plan = (await response.json()) as { fixes?: MapFix[] };
    return plan.fixes ?? [];
  } catch {
    return [];
  }
}

async function getAlerts(): Promise<AlertData | null> {
  try {
    const response = await fetch(`${API_BASE}/api/alerts?limit=50`, {
      cache: "no-store",
      headers: serverAuthHeaders(),
    });
    if (!response.ok) return null;
    return (await response.json()) as AlertData;
  } catch {
    return null;
  }
}

async function getDemoAttackGraph(): Promise<AttackGraphResponse> {
  const response = await fetch(
    `${API_BASE}/api/demo-attack-graph`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch demo attack graph");
  }

  return response.json();
}

async function getAttackGraph(): Promise<AttackGraphResponse> {
  const response = await fetch(
    `${API_BASE}/api/attack-graph`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error(`Attack graph API returned ${response.status}`);
  }

  return response.json();
}

type HostIntelligence = {
  address: string;
  hostname: string | null;
  service_count: number;
  vulnerability_count: number;
  critical_count: number;
  high_count: number;
  services: {
    port: number;
    protocol: string;
    name: string | null;
    product: string | null;
    version: string | null;
  }[];
};

type HostIntelligenceResponse = {
  count: number;
  hosts: HostIntelligence[];
};

type Vulnerability = {
  finding_id: string;
  host_address: string;
  port: number;
  title: string;
  severity: string;
  cvss_score: number | null;
  cves: string[];
};

type VulnerabilityResponse = {
  count: number;
  vulnerabilities: Vulnerability[];
};

async function getVulnerabilities(): Promise<VulnerabilityResponse> {
  const response = await fetch(
    `${API_BASE}/api/vulnerabilities`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch vulnerabilities");
  }

  return response.json();
}

const TAB_IDS = ["overview", "alerts", "fix-plan", "findings", "hosts", "surface", "paths", "simulations", "workbench"];
type TabSearchParams = Promise<{ tab?: string | string[] }>;

// Only the open tab is fetched and rendered, so the page opens fast and a slow endpoint cannot hold up the others.
async function DashboardContent({ searchParams }: { searchParams: TabSearchParams }) {
  await connection();
  const params = await searchParams;
  const requested = Array.isArray(params.tab) ? params.tab[0] : params.tab;
  const active = requested && TAB_IDS.includes(requested) ? requested : "overview";
  let data: VulnerabilityResponse = {
    count: 0,
    vulnerabilities: [],
  };
  let apiError = false;
  let graphError: string | null = null;
  let hostData: HostIntelligenceResponse = {
    count: 0,
    hosts: [],
  };

  let graphData: AttackGraphResponse = {
    node_count: 0,
    edge_count: 0,
    nodes: [],
    edges: [],
  };

  let simulationData: SimulationResponse | null = null;
  let networkData: NetworkSimulationData | null = null;
  let remediationData: RemediationData | null = null;


  let demoGraphData: AttackGraphResponse = {
    node_count: 0,
    edge_count: 0,
    nodes: [],
    edges: [],
  };

  // One failing endpoint must not blank the whole page: load each independently.
  const [vulnResult, hostResult, graphResult, demoGraphResult, simResult] =
    await Promise.allSettled([
      active === "overview" ? getVulnerabilities() : Promise.resolve(data),
      active === "hosts" ? getHostIntelligence() : Promise.resolve(hostData),
      active === "paths" ? getAttackGraph() : Promise.resolve(graphData),
      active === "paths" || active === "simulations" ? getDemoAttackGraph() : Promise.resolve(demoGraphData),
      active === "simulations" ? getDemoSimulation() : Promise.resolve<SimulationResponse | null>(null),
    ]);

  if (vulnResult.status === "fulfilled") data = vulnResult.value;
  else apiError = true;
  if (hostResult.status === "fulfilled") hostData = hostResult.value;
  if (graphResult.status === "fulfilled") graphData = graphResult.value;
  else graphError = graphResult.reason instanceof Error ? graphResult.reason.message : String(graphResult.reason);
  if (demoGraphResult.status === "fulfilled") demoGraphData = demoGraphResult.value;
  if (simResult.status === "fulfilled") simulationData = simResult.value;

  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };

  for (const item of data.vulnerabilities) {
    const severity = item.severity.toLowerCase();
    if (severity in counts) {
      counts[severity as keyof typeof counts]++;
    }
  }


  if (active === "simulations") {
    try {
      networkData = await getNetworkSimulation();
    } catch (error) {
      console.error("Network simulation unavailable:", error);
    }
    try {
      remediationData = await getRemediationSimulation();
    } catch (error) {
      console.error("Remediation simulation unavailable:", error);
    }
  }

  const mapFixes = active === "paths" ? await getMapFixes() : [];
  const alertData = await getAlerts();

  const severityRows = [
    { label: "Critical", value: counts.critical, bar: "bg-red-500", text: "text-red-400" },
    { label: "High", value: counts.high, bar: "bg-orange-500", text: "text-orange-400" },
    { label: "Medium", value: counts.medium, bar: "bg-amber-500", text: "text-amber-300" },
    { label: "Low", value: counts.low, bar: "bg-green-500", text: "text-green-400" },
    { label: "Info", value: counts.informational, bar: "bg-blue-500", text: "text-blue-400" },
  ];
  const total = data.count || 1;

  const overview = (
    <>
      <RiskCurve />

      <section className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <p className="text-xs text-slate-400">Total findings</p>
          <p className="mt-2 text-2xl font-semibold tabular-nums">{data.count.toLocaleString()}</p>
        </div>
        {severityRows.map((row) => (
          <div key={row.label} className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            <p className="text-xs text-slate-400">{row.label}</p>
            <p className={`mt-2 text-2xl font-semibold tabular-nums ${row.text}`}>
              {row.value.toLocaleString()}
            </p>
          </div>
        ))}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="text-sm font-semibold text-slate-200">Severity mix</h2>
        <div className="mt-3 flex h-3 overflow-hidden rounded-full bg-slate-800">
          {severityRows.map((row) => (
            <div
              key={row.label}
              className={row.bar}
              style={{ width: `${(row.value / total) * 100}%` }}
              title={`${row.label}: ${row.value}`}
            />
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
          {severityRows.map((row) => (
            <span key={row.label} className="flex items-center gap-2">
              <span className={`h-2 w-2 rounded-full ${row.bar}`} />
              {row.label} {row.value.toLocaleString()} ({((row.value / total) * 100).toFixed(0)}%)
            </span>
          ))}
        </div>
      </section>

      {alertData && alertData.summary.active_threats > 0 && (
        <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-900/60 bg-red-950/30 px-5 py-4">
          <p className="text-sm text-slate-200">
            <span className="font-semibold text-red-300">
              {alertData.summary.known_exploited} known-exploited
            </span>{" "}
            and {alertData.summary.active_threats - alertData.summary.known_exploited} other likely-to-be-exploited
            threats match your findings.
          </p>
          <p className="text-xs text-slate-400">Details are in the Threat alerts section.</p>
        </section>
      )}

      <div>
        <h2 className="mb-3 text-lg font-semibold">Do these three first</h2>
        <FixPlan top={3} compact />
      </div>
    </>
  );

  const hosts = (
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900">
      {hostData.hosts.length === 0 ? (
        <p className="p-6 text-sm text-slate-400">No hosts imported yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3 font-semibold">Host</th>
                <th className="px-4 py-3 text-right font-semibold">Services</th>
                <th className="px-4 py-3 text-right font-semibold">Findings</th>
                <th className="px-4 py-3 text-right font-semibold">Critical</th>
                <th className="px-4 py-3 text-right font-semibold">High</th>
                <th className="px-4 py-3 font-semibold">Exposed services</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {hostData.hosts.map((host) => (
                <tr key={host.address} className="align-top hover:bg-slate-800/40">
                  <td className="px-4 py-3">
                    <p className="font-medium text-slate-100">{host.address}</p>
                    <p className="text-xs text-slate-500">{host.hostname || "Unknown hostname"}</p>
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">{host.service_count}</td>
                  <td className="px-4 py-3 text-right tabular-nums">{host.vulnerability_count}</td>
                  <td className="px-4 py-3 text-right tabular-nums text-red-400">{host.critical_count}</td>
                  <td className="px-4 py-3 text-right tabular-nums text-orange-400">{host.high_count}</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1.5">
                      {host.services.map((service) => (
                        <span
                          key={`${service.protocol}-${service.port}`}
                          className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300"
                          title={`${service.product || "Unknown"} ${service.version || ""}`.trim()}
                        >
                          {service.name || "unknown"} {service.port}/{service.protocol}
                        </span>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );

  const demoNotice = (
    <p className="rounded-lg border border-amber-700/60 bg-amber-950/60 p-3 text-sm text-amber-200">
      These views use <strong>built-in demo data</strong>, not your scans, unless a selector says
      live.
    </p>
  );

  const tabs: ShellTab[] = [
    {
      id: "overview",
      label: "Overview",
      group: "Your scans",
      description: "What was found, and the first five things to fix.",
      node: overview,
    },
    {
      id: "alerts",
      label: alertData ? `Threat alerts (${alertData.summary.known_exploited} exploited)` : "Threat alerts",
      group: "Your scans",
      description: "Which of your findings are being exploited right now, and which fix removes each one.",
      node: <ThreatAlerts data={alertData} />,
    },
    {
      id: "fix-plan",
      label: "Fix plan",
      group: "Your scans",
      description: "Findings grouped into fixes and ordered by risk removed per hour of work.",
      node: <FixPlan top={15} />,
    },
    {
      id: "findings",
      label: "Findings",
      group: "Your scans",
      description: "Upload scanner reports and browse correlated findings.",
      node: (
        <section className="space-y-6 rounded-xl border border-slate-800 bg-slate-900 p-6">
          <ScannerUpload />
          <CorrelatedFindingsTable />
        </section>
      ),
    },
    {
      id: "hosts",
      label: "Hosts",
      group: "Your scans",
      description: "Discovered assets, exposed services and finding counts.",
      node: hosts,
    },
    {
      id: "surface",
      label: "Attack surface",
      group: "Your scans",
      description: "Triage of exposed services and remediation guidance.",
      node: (
        <>
          <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
            <AttackSurfaceTriage />
          </section>
          <details className="rounded-xl border border-slate-800 bg-slate-900 p-6">
            <summary className="cursor-pointer text-sm font-semibold text-slate-200">
              Per-host remediation actions (advanced, click to expand)
            </summary>
            <div className="mt-4">
              <RemediationIntelligence />
            </div>
          </details>
        </>
      ),
    },
    {
      id: "paths",
      label: "Attack paths",
      group: "Your scans",
      description: "See which fixes clear the most risk, or explore raw finding relationships.",
      node: <AttackGraphSelector liveGraph={graphData} demoGraph={demoGraphData} liveError={graphError} fixes={mapFixes} />,
    },
    {
      id: "simulations",
      label: "Simulations",
      group: "Demo and tools",
      description: "Risk simulations and what-if remediation.",
      node: (
        <>
          {demoNotice}
          <MissionControl graph={demoGraphData} />
          {simulationData && <MonteCarloAnalytics data={simulationData} />}
          {networkData && <NetworkSecurityAnalytics data={networkData} />}
          {remediationData && <RemediationAnalytics data={remediationData} />}
          <InteractiveRemediation />
          <NetworkRemediationSection />
          <InteractiveFirewallRemediation />
        </>
      ),
    },
    {
      id: "workbench",
      label: "Workbench",
      group: "Demo and tools",
      description: "Enterprise analysis tools.",
      node: <EnterpriseWorkbench />,
    },
  ];

  return (
    <AppShell
      tabs={tabs.map((tab) => (tab.id === active ? tab : { ...tab, node: null }))}
      activeId={active}
      banner={
        apiError ? (
          <div className="mb-6 rounded-xl border border-amber-700 bg-amber-950 p-4 text-sm text-amber-200">
            Backend unavailable. Start the API to load live data.
          </div>
        ) : null
      }
    />
  );
}


async function getHostIntelligence(): Promise<HostIntelligenceResponse> {
  const response = await fetch(
    `${API_BASE}/api/host-intelligence`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error("Failed to fetch host intelligence");
  }

  return response.json();
}


async function getNetworkRemediationData() {
  try {
    const response = await fetch(
      `${API_BASE}/api/remediation/network`,
      { cache: "no-store" }
    );

    if (!response.ok) {
      throw new Error(`Network remediation API returned ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    console.error("Network remediation unavailable:", error);
    return null;
  }
}

async function NetworkRemediationSection() {
  const data = await getNetworkRemediationData();
  return data === null ? null : <NetworkRemediationImpact data={data} />;
}

export default function Home({ searchParams }: { searchParams: TabSearchParams }) {
  return (
    <Suspense fallback={
      <main className="min-h-screen bg-slate-950 p-10 text-white">
        Loading RedForge X Security Dashboard...
      </main>
    }>
      <DashboardContent searchParams={searchParams} />
    </Suspense>
  );
}





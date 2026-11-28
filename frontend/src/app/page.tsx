import FixPlan from "./FixPlan";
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
import { API_BASE } from "../lib/api";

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
    throw new Error("Failed to fetch attack graph");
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

async function DashboardContent() {
  await connection();
  let data: VulnerabilityResponse = {
    count: 0,
    vulnerabilities: [],
  };
  let apiError = false;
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
      getVulnerabilities(),
      getHostIntelligence(),
      getAttackGraph(),
      getDemoAttackGraph(),
      getDemoSimulation(),
    ]);

  if (vulnResult.status === "fulfilled") data = vulnResult.value;
  else apiError = true;
  if (hostResult.status === "fulfilled") hostData = hostResult.value;
  if (graphResult.status === "fulfilled") graphData = graphResult.value;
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

  return (
    <main className="min-h-screen bg-slate-950 p-6 text-white md:p-10">
      <div className="mx-auto max-w-7xl">
        <header className="mb-10 border-b border-slate-800 pb-6">
          <p className="mb-2 text-sm font-semibold tracking-widest text-red-400">
            REDFORGE X
          </p>
          <h1 className="text-3xl font-bold md:text-4xl">
            Security Intelligence Dashboard
          </h1>
          <p className="mt-3 text-slate-400">
            Scan results, grouped into the fixes that matter most
          </p>
        </header>

        {apiError && (
          <div className="mb-6 rounded-xl border border-amber-700 bg-amber-950 p-4 text-amber-200">
            Backend unavailable. Start FastAPI on port 8000 to load live data.
          </div>
        )}

        <FixPlan />

        <section className="mb-10 grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
          {[
            ["Total Findings", data.count],
            ["Critical", counts.critical],
            ["High", counts.high],
            ["Medium", counts.medium],
            ["Low", counts.low],
            ["Informational", counts.informational],
          ].map(([label, value]) => (
            <div
              key={label}
              className="rounded-xl border border-slate-800 bg-slate-900 p-5"
            >
              <p className="text-sm text-slate-400">{label}</p>
              <p className="mt-3 text-3xl font-bold">{value}</p>
            </div>
          ))}
        </section>

        <section className="mb-10 rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h2 className="text-xl font-semibold">Severity Distribution</h2>
          <p className="mt-1 text-sm text-slate-400">
            Vulnerability breakdown by severity level
          </p>

          <div className="mt-6 space-y-5">
            {[
              { label: "Critical", value: counts.critical, color: "bg-red-500" },
              { label: "High", value: counts.high, color: "bg-orange-500" },
              { label: "Medium", value: counts.medium, color: "bg-amber-500" },
              { label: "Low", value: counts.low, color: "bg-green-500" },
              {
                label: "Informational",
                value: counts.informational,
                color: "bg-blue-500",
              },
            ].map((item) => {
              const percentage = data.count
                ? (item.value / data.count) * 100
                : 0;

              return (
                <div key={item.label}>
                  <div className="mb-2 flex justify-between text-sm">
                    <span className="text-slate-300">{item.label}</span>
                    <span className="text-slate-400">
                      {item.value} ({percentage.toFixed(0)}%)
                    </span>
                  </div>
                  <div className="h-3 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${item.color}`}
                      style={{ width: `${percentage}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section className="mt-10">
          <div className="mb-5">
            <h2 className="text-xl font-semibold">Host Intelligence</h2>
            <p className="mt-1 text-sm text-slate-400">
              Discovered assets, exposed services, and correlated vulnerabilities
            </p>
          </div>

          <div className="grid gap-5 md:grid-cols-2">
            {hostData.hosts.map((host) => (
              <div
                key={host.address}
                className="rounded-xl border border-slate-800 bg-slate-900 p-6"
              >
                <h3 className="text-lg font-semibold">{host.address}</h3>
                <p className="mt-1 text-sm text-slate-400">
                  {host.hostname || "Unknown hostname"}
                </p>

                <div className="mt-5 grid grid-cols-3 gap-3">
                  <div>
                    <p className="text-xs text-slate-400">Services</p>
                    <p className="text-2xl font-bold">{host.service_count}</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-400">Findings</p>
                    <p className="text-2xl font-bold">
                      {host.vulnerability_count}
                    </p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-400">High</p>
                    <p className="text-2xl font-bold text-orange-400">
                      {host.high_count}
                    </p>
                  </div>
                </div>

                <div className="mt-6 border-t border-slate-800 pt-4">
                  <p className="mb-3 text-sm font-semibold text-slate-300">
                    Exposed Services
                  </p>
                  <div className="space-y-2">
                    {host.services.map((service) => (
                      <div
                        key={`${service.protocol}-${service.port}`}
                        className="flex justify-between rounded-lg bg-slate-800 p-3 text-sm"
                      >
                        <span>
                          {service.name || "Unknown"} ({service.port}/
                          {service.protocol})
                        </span>
                        <span className="text-slate-400">
                          {service.product || "Unknown"} {service.version || ""}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <p className="mt-10 rounded-lg border border-slate-800 bg-slate-900 p-3 text-sm text-slate-400">
          The next three sections (mission control, attack graph and Monte Carlo) use <strong>built-in demo
          data</strong>, not your scans, unless the selector says live.
        </p>

        <MissionControl graph={demoGraphData} />

        <AttackGraphSelector
          liveGraph={graphData}
          demoGraph={demoGraphData}
        />

        {simulationData && (
          <MonteCarloAnalytics data={simulationData} />
        )}

        {networkData && (
          <NetworkSecurityAnalytics data={networkData} />
        )}

        {remediationData && (
          <RemediationAnalytics data={remediationData} />
        )}

        <InteractiveRemediation />

        <NetworkRemediationSection />

        <InteractiveFirewallRemediation />




        <section className="mt-10 rounded-xl border border-slate-800 bg-slate-900 p-6"><h2 className="mb-4 text-xl font-semibold">Real Vulnerability Findings</h2><div className="mb-6"><ScannerUpload /></div>
            <CorrelatedFindingsTable /></section>
        <section className="mt-10 rounded-xl border border-slate-800 bg-slate-900 p-6">
          <AttackSurfaceTriage />
        </section>
        <section className="mt-10 rounded-xl border border-slate-800 bg-slate-900 p-6">
          <RemediationIntelligence />
        </section>
        <EnterpriseWorkbench />
        <footer className="mt-8 text-center text-xs text-slate-500">
          RedForge X | open-source portfolio project, not a certified security product
        </footer>
      </div>
    </main>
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

export default function Home() {
  return (
    <Suspense fallback={
      <main className="min-h-screen bg-slate-950 p-10 text-white">
        Loading RedForge X Security Dashboard...
      </main>
    }>
      <DashboardContent />
    </Suspense>
  );
}





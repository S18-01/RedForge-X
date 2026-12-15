"""Rebuilds the data behind the website's dashboard views (redforge-x.vercel.app) from the bundled
sample scans, using the same code paths as the API: parsers and normalizer, rfbench.dbadapter.plan_from_rows,
rfbench.alerts.compute_alerts, redforge.simulation, redforge.network_remediation and redforge.path_intelligence.
No database or server is needed.  Usage:  python scripts/export_site_snapshot.py > snapshot.json
"""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace as NS

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from redforge.nessus_parser import parse_nessus  # noqa: E402
from redforge.normalizer import deduplicate_findings, normalize_nessus, normalize_nuclei, normalize_trivy  # noqa: E402
from redforge.nuclei_parser import parse_nuclei  # noqa: E402
from redforge.trivy_parser import parse_trivy  # noqa: E402
from rfbench.alerts import compute_alerts  # noqa: E402
from rfbench.config import Config  # noqa: E402
from rfbench.dbadapter import plan_from_rows  # noqa: E402

FIELDS = ["finding_id", "host_address", "port", "protocol", "plugin_id", "title", "severity", "cvss_score", "cves", "description", "solution", "evidence"]


def main() -> None:
    from redforge.network_remediation import simulate_network_remediation
    from redforge.path_intelligence import build_exposure_assessments
    from redforge.remediation_intelligence import build_remediation_plan
    from redforge.scenario_graph import build_scenario_graph
    from redforge.simulation import simulate_attack_path, simulate_correlated_attack_path, wilson_interval
    from redforge.topology import load_topology
    from redforge.what_if import simulate_remediation

    records = {}
    for parse, norm, name in [(parse_trivy, normalize_trivy, "trivy.json"), (parse_nuclei, normalize_nuclei, "nuclei.jsonl"), (parse_nessus, normalize_nessus, "nessus.nessus")]:
        raw, _ = parse(ROOT / "data" / "sample" / name)
        for f in deduplicate_findings([norm(r) for r in raw]):
            records[f.finding_id] = f.model_dump()
    rows = [{k: r.get(k) for k in FIELDS} | {"cves": r.get("cves") or []} for r in records.values()]
    cfg = Config.load()
    p = [0.60, 0.50, 0.40]
    ind = simulate_attack_path(p, trials=5000, seed=42)
    cor = simulate_correlated_attack_path(p, trials=5000, seed=42, correlation=0.35)
    steps = [{"host": "10.10.1.10", "port": 80}, {"host": "10.10.2.10", "port": 445}, {"host": "10.10.3.10", "port": 445}]
    topo = load_topology("data/sample/topology.yaml")
    firewall = {}
    for label, flow, port in [("DMZ to Corporate | TCP 445", 1, 445), ("Corporate to Data | TCP 445", 2, 445), ("Internet to DMZ | TCP 443", 0, 443), ("Internet to DMZ | TCP 80", 0, 80)]:
        firewall[label] = simulate_network_remediation(topology=topo, starting_zone="internet", steps=steps, probabilities=p, flow_index=flow, blocked_port=port, trials=5000, seed=42, correlation=0.35)
    vulns = [NS(**r) for r in records.values()]
    assessments = build_exposure_assessments(vulns, [])
    graph = build_scenario_graph()
    out = {
        "rows": rows,
        "plan": plan_from_rows(rows, cfg, top=20),
        "alerts": compute_alerts(rows, cfg),
        "attack_scenario": {"nodes": [n.model_dump() for n in graph.nodes], "edges": [e.model_dump() for e in graph.edges]},
        "simulation": {"independent": [ind.success_probability, list(wilson_interval(ind.successes, ind.trials))], "correlated": [cor.success_probability, list(wilson_interval(cor.successes, cor.trials))]},
        "what_if": {k: simulate_remediation(probabilities=p, target_step=1, patched_probability=v, trials=10000, seed=42).__dict__ for k, v in [("no_patch", 0.5), ("partial_patch", 0.2), ("complete_patch", 0.0)]},
        "firewall": firewall,
        "exposure": assessments,
        "remediation": build_remediation_plan(assessments),
    }
    json.dump(out, sys.stdout, indent=1, default=str)


if __name__ == "__main__":
    main()

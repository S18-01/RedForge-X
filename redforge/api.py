import os

from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi import Depends, FastAPI, HTTPException, Request
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from redforge.database import get_db

app = FastAPI(
    title="RedForge X API",
    description="Enterprise Vulnerability Intelligence and Attack Path Analysis",
    version="0.1.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3002",
        "http://127.0.0.1:3002",
        # extra website addresses, e.g. a hosted dashboard: REDFORGE_CORS_ORIGINS="https://a.example,https://b.example"
        *[o.strip() for o in os.environ.get("REDFORGE_CORS_ORIGINS", "").split(",") if o.strip()],
    ],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)



@app.middleware("http")
async def read_only_guard(request: Request, call_next):
    """Public demo mode (REDFORGE_READ_ONLY=1): only reads are allowed from outside the server itself.

    The server's own start-up script may still load the sample scans from 127.0.0.1."""
    if os.environ.get("REDFORGE_READ_ONLY") == "1" and request.method not in ("GET", "HEAD", "OPTIONS"):
        host = request.client.host if request.client else ""
        if host not in ("127.0.0.1", "::1"):
            return JSONResponse({"detail": "This public demo is read-only."}, status_code=403)
    return await call_next(request)


@app.get("/health")
def health():
    return {"status": "ok", "service": "redforge-x-api"}


@app.get("/health/database")
def database_health(request: Request, db: Session = Depends(get_db)):
    # The public health endpoint remains minimal; database metadata requires
    # administrator credentials outside local development.
    from redforge.enterprise_security import authenticate
    authenticate(request, 'admin')
    database = db.execute(text("SELECT current_database()")).scalar_one()
    return {"status": "ok", "database": database}

from redforge.pg_models import HostRecord, ServiceRecord


@app.get("/api/hosts")
def list_hosts(db: Session = Depends(get_db)):
    hosts = db.query(HostRecord).order_by(HostRecord.address).all()
    return {
        "count": len(hosts),
        "hosts": [
            {"address": host.address, "hostname": host.hostname}
            for host in hosts
        ],
    }


@app.get("/api/services")
def list_services(db: Session = Depends(get_db)):
    services = db.query(ServiceRecord).order_by(
        ServiceRecord.host_address, ServiceRecord.port
    ).all()
    return {
        "count": len(services),
        "services": [
            {
                "host_address": service.host_address,
                "port": service.port,
                "protocol": service.protocol,
                "name": service.name,
                "product": service.product,
                "version": service.version,
            }
            for service in services
        ],
    }

from redforge.pg_models import VulnerabilityRecord


@app.get("/api/vulnerabilities/summary")
def vulnerability_summary(db: Session = Depends(get_db)):
    """Counts only (no finding text), so the Overview does not download every finding."""
    rows = db.query(VulnerabilityRecord.severity, func.count()).group_by(VulnerabilityRecord.severity).all()
    counts = {str(severity or "").lower(): int(n) for severity, n in rows}
    return {"count": sum(counts.values()), "severity_counts": counts}


@app.get("/api/vulnerabilities")
def list_vulnerabilities(db: Session = Depends(get_db)):
    vulnerabilities = db.query(VulnerabilityRecord).order_by(
        VulnerabilityRecord.host_address,
        VulnerabilityRecord.port
    ).all()

    return {
        "count": len(vulnerabilities),
        "vulnerabilities": [
            {
                "finding_id": v.finding_id,
                "host_address": v.host_address,
                "port": v.port,
                "protocol": v.protocol,
                "plugin_id": v.plugin_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cves": v.cves,
                "description": v.description,
                "solution": v.solution,
                "evidence": v.evidence,
            }
            for v in vulnerabilities
        ],
    }

@app.get("/api/host-intelligence")
def host_intelligence(db: Session = Depends(get_db)):
    hosts = db.query(HostRecord).order_by(HostRecord.address).all()
    services = db.query(ServiceRecord).all()
    vulnerabilities = db.query(VulnerabilityRecord).all()

    results = []

    for host in hosts:
        host_services = [
            s for s in services if s.host_address == host.address
        ]
        host_findings = [
            v for v in vulnerabilities if v.host_address == host.address
        ]

        results.append({
            "address": host.address,
            "hostname": host.hostname,
            "service_count": len(host_services),
            "vulnerability_count": len(host_findings),
            "critical_count": sum(
                v.severity == "critical" for v in host_findings
            ),
            "high_count": sum(
                v.severity == "high" for v in host_findings
            ),
            "services": [
                {
                    "port": s.port,
                    "protocol": s.protocol,
                    "name": s.name,
                    "product": s.product,
                    "version": s.version,
                }
                for s in host_services
            ],
        })

    return {"count": len(results), "hosts": results}

from redforge.attack_graph import build_attack_graph


@app.get("/api/attack-graph")
def get_attack_graph(db: Session = Depends(get_db)):
    hosts = db.query(HostRecord).all()
    services = db.query(ServiceRecord).all()
    vulnerabilities = db.query(VulnerabilityRecord).all()

    graph = build_attack_graph(
        hosts,
        services,
        vulnerabilities,
    )

    return {
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edges),
        "nodes": [
            node.model_dump()
            for node in graph.nodes
        ],
        "edges": [
            edge.model_dump()
            for edge in graph.edges
        ],
    }


from redforge.attack_rules import load_attack_rules, match_attack_rules


@app.get("/api/attack-techniques")
def get_attack_techniques(db: Session = Depends(get_db)):
    rules = load_attack_rules()
    vulnerabilities = db.query(VulnerabilityRecord).all()

    techniques = []
    unmatched = []

    for vulnerability in vulnerabilities:
        matches = match_attack_rules(
            vulnerability.title,
            vulnerability.description or "",
            rules,
        )

        if not matches:
            unmatched.append(vulnerability.finding_id)

        for match in matches:
            techniques.append({
                "finding_id": vulnerability.finding_id,
                "host": vulnerability.host_address,
                "port": vulnerability.port,
                "vulnerability": vulnerability.title,
                "severity": vulnerability.severity,
                **match,
            })

    return {
        "total_findings": len(vulnerabilities),
        "matched_techniques": len(techniques),
        "unmatched_findings": len(unmatched),
        "techniques": techniques,
    }


from redforge.scenario_graph import build_scenario_graph


@app.get("/api/demo-attack-graph")
def get_demo_attack_graph():
    graph = build_scenario_graph()

    return {
        "scenario": "redforge-demo-attack-path",
        "synthetic": True,
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edges),
        "nodes": [node.model_dump() for node in graph.nodes],
        "edges": [edge.model_dump() for edge in graph.edges],
    }



from redforge.simulation import (
    simulate_attack_path,
    simulate_correlated_attack_path,
    wilson_interval,
)


@app.get("/api/demo-simulation")
def get_demo_simulation():
    probabilities = [0.60, 0.50, 0.40]
    trials = 5000
    seed = 42
    correlation = 0.35

    independent = simulate_attack_path(
        probabilities,
        trials=trials,
        seed=seed,
    )

    correlated = simulate_correlated_attack_path(
        probabilities,
        trials=trials,
        seed=seed,
        correlation=correlation,
    )

    independent_ci = wilson_interval(
        independent.successes,
        independent.trials,
    )

    correlated_ci = wilson_interval(
        correlated.successes,
        correlated.trials,
    )

    return {
        "scenario": "redforge-demo-attack-path",
        "synthetic": True,
        "trials": trials,
        "seed": seed,
        "step_probabilities": probabilities,
        "correlation": correlation,
        "independent": {
            "successes": independent.successes,
            "probability": independent.success_probability,
            "confidence_interval": list(independent_ci),
        },
        "correlated": {
            "successes": correlated.successes,
            "probability": correlated.success_probability,
            "confidence_interval": list(correlated_ci),
        },
        "difference_percentage_points": round(
            (
                correlated.success_probability
                - independent.success_probability
            ) * 100,
            2,
        ),
    }


from redforge.topology import load_topology
from redforge.network_simulation import simulate_network_attack_path


@app.get("/api/network-simulation")
def get_network_simulation():
    topology = load_topology()

    allowed_steps = [
        {"host": "10.10.1.10", "port": 80},
        {"host": "10.10.2.10", "port": 445},
        {"host": "10.10.3.10", "port": 445},
    ]

    blocked_steps = [
        {"host": "10.10.1.10", "port": 80},
        {"host": "10.10.3.10", "port": 445},
    ]

    allowed = simulate_network_attack_path(
        topology,
        "internet",
        allowed_steps,
        [0.60, 0.50, 0.40],
    )

    blocked = simulate_network_attack_path(
        topology,
        "internet",
        blocked_steps,
        [0.60, 0.40],
    )

    return {
        "scenario": "redforge-demo-network",
        "synthetic": True,
        "allowed_path": allowed,
        "blocked_path": blocked,
        "network_zones": list(topology["zones"].keys()),
        "crown_jewels": topology["crown_jewels"],
    }


@app.get("/api/remediation/what-if")
def get_remediation_what_if():
    from redforge.what_if import simulate_remediation

    probabilities = [0.60, 0.50, 0.40]
    scenarios = {}

    for name, patched_probability in [
        ("no_patch", 0.50),
        ("partial_patch", 0.20),
        ("complete_patch", 0.00),
    ]:
        result = simulate_remediation(
            probabilities=probabilities,
            target_step=1,
            patched_probability=patched_probability,
            trials=10000,
            seed=42,
        )
        scenarios[name] = result.__dict__

    return {
        "scenario": "redforge-demo-remediation",
        "synthetic": True,
        "attack_path_probabilities": probabilities,
        "target_step": 1,
        "scenarios": scenarios,
    }


@app.get("/api/remediation/network")
def get_network_remediation():
    from redforge.topology import load_topology
    from redforge.network_remediation import simulate_network_remediation

    topology = load_topology("data/sample/topology.yaml")

    steps = [
        {"host": "10.10.1.10", "port": 80},
        {"host": "10.10.2.10", "port": 445},
        {"host": "10.10.3.10", "port": 445},
    ]

    result = simulate_network_remediation(
        topology=topology,
        starting_zone="internet",
        steps=steps,
        probabilities=[0.60, 0.50, 0.40],
        flow_index=2,
        blocked_port=445,
        trials=5000,
        seed=42,
        correlation=0.35,
    )

    return {
        "scenario": "redforge-network-remediation",
        **result,
    }


@app.get("/api/remediation/network/interactive")
def get_interactive_network_remediation(
    flow_index: int = 2,
    blocked_port: int = 445,
):
    from fastapi import HTTPException
    from redforge.topology import load_topology
    from redforge.network_remediation import simulate_network_remediation

    topology = load_topology("data/sample/topology.yaml")

    steps = [
        {"host": "10.10.1.10", "port": 80},
        {"host": "10.10.2.10", "port": 445},
        {"host": "10.10.3.10", "port": 445},
    ]

    try:
        return simulate_network_remediation(
            topology=topology,
            starting_zone="internet",
            steps=steps,
            probabilities=[0.60, 0.50, 0.40],
            flow_index=flow_index,
            blocked_port=blocked_port,
            trials=5000,
            seed=42,
            correlation=0.35,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


from redforge.scan_api import router as scan_router

app.include_router(scan_router)

from redforge.plan_api import router as plan_router

app.include_router(plan_router)

from redforge.trends_api import router as trends_router

app.include_router(trends_router)

from redforge.correlated_api import router as correlated_router
app.include_router(correlated_router)


# Day 8: evidence-linked attack surface triage
from redforge.path_intelligence_api import router as path_intelligence_router
app.include_router(path_intelligence_router)

# Day 9: read-only remediation intelligence
from redforge.remediation_intelligence_api import router as remediation_intelligence_router
app.include_router(remediation_intelligence_router)

# Enterprise evidence paths and dependency-aware remediation planning
from redforge.enterprise_intelligence_api import router as enterprise_intelligence_router
app.include_router(enterprise_intelligence_router)

# Phase 2: offline cloud configuration intelligence
from redforge.cloud_intelligence_api import router as cloud_intelligence_router
app.include_router(cloud_intelligence_router)

# Phase 3: hypothetical simulation, calibration and exact remediation optimization
from redforge.advanced_simulation_api import router as advanced_simulation_router
app.include_router(advanced_simulation_router)

# Phase 4: local-only optional enterprise API key roles and audit trail
from redforge.enterprise_security_api import router as enterprise_security_router
app.include_router(enterprise_security_router)

from redforge.enterprise_security import record as record_enterprise_event
from redforge.application_access import authorize_api_request
from fastapi.responses import JSONResponse

@app.middleware('http')
async def application_access_middleware(request, call_next):
    path = request.url.path
    if not (path == '/api' or path.startswith('/api/')):
        return await call_next(request)
    try:
        principal = authorize_api_request(request)
    except HTTPException as exc:
        # Keep audit failures visible rather than silently losing events.
        record_enterprise_event('unauthenticated', path, exc.status_code)
        return JSONResponse({'detail': exc.detail}, status_code=exc.status_code)
    response = await call_next(request)
    if principal is not None:
        record_enterprise_event(principal['identity'], path, response.status_code)
    return response

# Phase 5: bounded forecasting and export endpoints
from redforge.enterprise_reporting_api import router as enterprise_reporting_router
app.include_router(enterprise_reporting_router)

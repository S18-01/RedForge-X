from redforge.attack_rules import load_attack_rules, match_attack_rules
from pydantic import BaseModel, Field


class AttackNode(BaseModel):
    id: str
    label: str
    node_type: str
    severity: str | None = None


class AttackEdge(BaseModel):
    source: str
    target: str
    relationship: str


class AttackGraph(BaseModel):
    nodes: list[AttackNode] = Field(default_factory=list)
    edges: list[AttackEdge] = Field(default_factory=list)


def build_attack_graph(hosts, services, vulnerabilities) -> AttackGraph:
    graph = AttackGraph()
    seen_nodes = set()
    seen_edges = set()

    def add_node(node: AttackNode):
        if node.id not in seen_nodes:
            graph.nodes.append(node)
            seen_nodes.add(node.id)

    def add_edge(edge: AttackEdge):
        key = (edge.source, edge.target, edge.relationship)
        if key not in seen_edges:
            graph.edges.append(edge)
            seen_edges.add(key)

    for host in hosts:
        add_node(
            AttackNode(
                id=f"host:{host.address}",
                label=host.address,
                node_type="host",
            )
        )

    for service in services:
        service_id = (
            f"service:{service.host_address}:"
            f"{service.protocol}:{service.port}"
        )

        add_node(
            AttackNode(
                id=service_id,
                label=f"{service.name or 'unknown'}:{service.port}",
                node_type="service",
            )
        )

        add_edge(
            AttackEdge(
                source=f"host:{service.host_address}",
                target=service_id,
                relationship="exposes",
            )
        )

    for vulnerability in vulnerabilities:
        vulnerability_id = f"vulnerability:{vulnerability.finding_id}"
        service_id = (
            f"service:{vulnerability.host_address}:"
            f"{vulnerability.protocol}:{vulnerability.port}"
        )

        add_node(
            AttackNode(
                id=vulnerability_id,
                label=vulnerability.title,
                node_type="vulnerability",
                severity=vulnerability.severity,
            )
        )

        if service_id in seen_nodes:
            add_edge(
                AttackEdge(
                    source=service_id,
                    target=vulnerability_id,
                    relationship="affected_by",
                )
            )
        else:
            add_edge(
                AttackEdge(
                    source=f"host:{vulnerability.host_address}",
                    target=vulnerability_id,
                    relationship="affected_by",
                )
            )

    rules = load_attack_rules()  # parse the YAML once, not once per finding

    for vulnerability in vulnerabilities:
        matches = match_attack_rules(
            vulnerability.title,
            vulnerability.description or "",
            rules,
        )

        for match in matches:
            technique_id = (
                f"technique:{vulnerability.finding_id}:{match['rule_id']}"
            )

            add_node(
                AttackNode(
                    id=technique_id,
                    label=match["name"],
                    node_type="technique",
                )
            )

            add_edge(
                AttackEdge(
                    source=f"vulnerability:{vulnerability.finding_id}",
                    target=technique_id,
                    relationship="may_enable",
                )
            )

    return graph

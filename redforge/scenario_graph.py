import json
from pathlib import Path

from redforge.attack_graph import AttackGraph, AttackNode, AttackEdge
from redforge.attack_rules import match_attack_rules


def build_scenario_graph(
    path: str = "data/sample/attack_scenario.json",
) -> AttackGraph:
    scenario = json.loads(
        Path(path).read_text(encoding="utf-8-sig")
    )

    graph = AttackGraph()
    seen_nodes = set()
    seen_edges = set()

    def add_node(node: AttackNode) -> None:
        if node.id not in seen_nodes:
            graph.nodes.append(node)
            seen_nodes.add(node.id)

    def add_edge(edge: AttackEdge) -> None:
        key = (edge.source, edge.target, edge.relationship)
        if key not in seen_edges:
            graph.edges.append(edge)
            seen_edges.add(key)

    for host in scenario["hosts"]:
        add_node(
            AttackNode(
                id=f"host:{host['address']}",
                label=host["hostname"],
                node_type="host",
            )
        )

    for index, finding in enumerate(scenario["findings"]):
        host_id = f"host:{finding['host']}"
        vulnerability_id = f"vulnerability:demo:{index}"

        add_node(
            AttackNode(
                id=vulnerability_id,
                label=finding["title"],
                node_type="vulnerability",
                severity=finding["severity"],
            )
        )

        add_edge(
            AttackEdge(
                source=host_id,
                target=vulnerability_id,
                relationship="has_finding",
            )
        )

        for match in match_attack_rules(finding["title"]):
            technique_id = f"technique:demo:{index}:{match['rule_id']}"

            add_node(
                AttackNode(
                    id=technique_id,
                    label=match["name"],
                    node_type="technique",
                )
            )

            add_edge(
                AttackEdge(
                    source=vulnerability_id,
                    target=technique_id,
                    relationship="may_enable",
                )
            )

    return graph

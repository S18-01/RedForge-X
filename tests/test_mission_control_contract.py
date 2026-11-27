"""Contract checks for the bundled, synthetic attack-path scenario."""
from pathlib import Path
import json
from redforge.attack_rules import load_attack_rules
from redforge.scenario_graph import build_scenario_graph

ROOT = Path(__file__).resolve().parents[1]

def test_scenario_fixture_and_rules_are_packaged():
    data = json.loads((ROOT / "data/sample/attack_scenario.json").read_text(encoding="utf-8-sig"))
    assert data["hosts"] and data["findings"]
    assert load_attack_rules(ROOT / "rules/attack_rules.yaml")

def test_demo_graph_references_existing_nodes():
    graph = build_scenario_graph(str(ROOT / "data/sample/attack_scenario.json"))
    ids = {node.id for node in graph.nodes}
    assert ids
    assert all(edge.source in ids and edge.target in ids for edge in graph.edges)

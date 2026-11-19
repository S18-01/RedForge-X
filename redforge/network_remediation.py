from copy import deepcopy
from typing import Any

from redforge.network_simulation import simulate_network_attack_path


def simulate_network_remediation(
    topology: dict[str, Any],
    starting_zone: str,
    steps: list[dict[str, Any]],
    probabilities: list[float],
    flow_index: int,
    blocked_port: int,
    trials: int = 5000,
    seed: int = 42,
    correlation: float = 0.35,
) -> dict[str, Any]:
    """Compare an attack path before and after blocking a network port.

    The original topology is not modified.
    """

    baseline = simulate_network_attack_path(
        topology, starting_zone, steps, probabilities,
        trials=trials, seed=seed, correlation=correlation,
    )

    modified = deepcopy(topology)
    flows = modified.get("flows", [])

    if not 0 <= flow_index < len(flows):
        raise ValueError("Invalid network flow index")

    flow = flows[flow_index]
    ports = flow.get("ports", [])

    if blocked_port not in ports:
        raise ValueError("Port not present in selected flow")

    flow["ports"] = [
        port for port in ports if port != blocked_port
    ]

    after = simulate_network_attack_path(
        modified, starting_zone, steps, probabilities,
        trials=trials, seed=seed, correlation=correlation,
    )

    before_probability = baseline["correlated_probability"]
    after_probability = after["correlated_probability"]

    return {
        "synthetic": True,
        "remediation": {
            "type": "network_port_block",
            "flow_index": flow_index,
            "blocked_port": blocked_port,
        },
        "before": baseline,
        "after": after,
        "absolute_risk_reduction": round(
            before_probability - after_probability, 6
        ),
        "relative_risk_reduction": round(
            (before_probability - after_probability)
            / before_probability if before_probability else 0.0,
            6,
        ),
    }

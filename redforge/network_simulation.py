from typing import Any

from redforge.path_analysis import evaluate_attack_path
from redforge.simulation import (
    simulate_attack_path,
    simulate_correlated_attack_path,
    wilson_interval,
)


def simulate_network_attack_path(
    topology: dict[str, Any],
    starting_zone: str,
    steps: list[dict[str, Any]],
    probabilities: list[float],
    trials: int = 5000,
    seed: int = 42,
    correlation: float = 0.35,
) -> dict[str, Any]:
    """Simulate an attack path subject to network reachability."""

    if not steps:
        raise ValueError("Attack path must contain at least one step")

    if len(steps) != len(probabilities):
        raise ValueError("Each attack step requires one probability")

    if trials <= 0:
        raise ValueError("Trials must be positive")

    if not all(
        isinstance(p, (int, float))
        and not isinstance(p, bool)
        and 0 <= p <= 1
        for p in probabilities
    ):
        raise ValueError("Probabilities must be between 0 and 1")

    if not 0 <= correlation < 1:
        raise ValueError("Correlation must be between 0 and 1 (exclusive)")

    path = evaluate_attack_path(
        topology,
        starting_zone,
        steps,
    )

    if not path["reachable"]:
        return {
            "reachable": False,
            "path": path,
            "independent_probability": 0.0,
            "correlated_probability": 0.0,
            "reason": "Blocked by modeled network topology",
        }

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

    return {
        "reachable": True,
        "path": path,
        "trials": trials,
        "seed": seed,
        "correlation": correlation,
        "independent_probability": independent.success_probability,
        "correlated_probability": correlated.success_probability,
        "independent_ci": wilson_interval(
            independent.successes, trials
        ),
        "correlated_ci": wilson_interval(
            correlated.successes, trials
        ),
        "synthetic": True,
    }

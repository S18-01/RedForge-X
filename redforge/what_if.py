from dataclasses import dataclass
from math import prod
import random


@dataclass(frozen=True)
class WhatIfResult:
    baseline_probability: float
    remediated_probability: float
    absolute_risk_reduction: float
    relative_risk_reduction: float
    trials: int
    seed: int


def simulate_remediation(
    probabilities: list[float],
    target_step: int,
    patched_probability: float = 0.0,
    trials: int = 10000,
    seed: int = 42,
) -> WhatIfResult:
    """Compare a serial attack path before and after remediation.

    Uses paired random samples and assumes independent steps.
    """

    if not probabilities:
        raise ValueError("Attack path cannot be empty")

    if any(not 0 <= p <= 1 for p in probabilities):
        raise ValueError("Probabilities must be between 0 and 1")

    if not 0 <= target_step < len(probabilities):
        raise ValueError("Invalid remediation target step")

    if not 0 <= patched_probability <= 1:
        raise ValueError("Invalid patched probability")

    if patched_probability > probabilities[target_step]:
        raise ValueError("Patch cannot increase success probability")

    if trials <= 0:
        raise ValueError("Trials must be positive")

    rng = random.Random(seed)
    remediated = probabilities.copy()
    remediated[target_step] = patched_probability

    baseline_successes = 0
    patched_successes = 0

    for _ in range(trials):
        draws = [rng.random() for _ in probabilities]

        if all(
            draw < probability
            for draw, probability in zip(draws, probabilities)
        ):
            baseline_successes += 1

        if all(
            draw < probability
            for draw, probability in zip(draws, remediated)
        ):
            patched_successes += 1

    baseline = baseline_successes / trials
    patched = patched_successes / trials
    reduction = baseline - patched

    return WhatIfResult(
        baseline_probability=round(baseline, 6),
        remediated_probability=round(patched, 6),
        absolute_risk_reduction=round(reduction, 6),
        relative_risk_reduction=round(
            reduction / baseline if baseline else 0.0, 6
        ),
        trials=trials,
        seed=seed,
    )

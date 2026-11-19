from dataclasses import dataclass
import random


@dataclass
class SimulationResult:
    trials: int
    successes: int
    success_probability: float
    seed: int


def simulate_exploit(
    probability: float,
    trials: int = 5000,
    seed: int = 42,
) -> SimulationResult:
    if not 0.0 <= probability <= 1.0:
        raise ValueError("Probability must be between 0 and 1")

    if trials <= 0:
        raise ValueError("Trials must be greater than zero")

    rng = random.Random(seed)
    successes = sum(
        rng.random() < probability
        for _ in range(trials)
    )

    return SimulationResult(
        trials=trials,
        successes=successes,
        success_probability=successes / trials,
        seed=seed,
    )



def wilson_interval(
    successes: int,
    trials: int,
    z: float = 1.96,
) -> tuple[float, float]:
    if trials <= 0:
        raise ValueError("Trials must be greater than zero")
    if not 0 <= successes <= trials:
        raise ValueError("Invalid success count")
    if z <= 0:
        raise ValueError("z must be positive")

    p = successes / trials
    z2 = z * z
    denominator = 1 + z2 / trials
    center = (p + z2 / (2 * trials)) / denominator
    margin = (
        z
        * (
            p * (1 - p) / trials
            + z2 / (4 * trials * trials)
        ) ** 0.5
        / denominator
    )

    return (
        max(0.0, center - margin),
        min(1.0, center + margin),
    )



def simulate_attack_path(
    probabilities: list[float],
    trials: int = 5000,
    seed: int = 42,
) -> SimulationResult:
    if not probabilities:
        raise ValueError("Attack path must contain at least one step")
    if any(not 0.0 <= p <= 1.0 for p in probabilities):
        raise ValueError("Each probability must be between 0 and 1")
    if trials <= 0:
        raise ValueError("Trials must be greater than zero")

    rng = random.Random(seed)
    successes = 0

    for _ in range(trials):
        # Draw every step independently in each trial.
        # The complete path succeeds only when all steps succeed.
        if all(rng.random() < p for p in probabilities):
            successes += 1

    return SimulationResult(
        trials=trials,
        successes=successes,
        success_probability=successes / trials,
        seed=seed,
    )



def simulate_correlated_attack_path(
    probabilities: list[float],
    trials: int = 5000,
    seed: int = 42,
    correlation: float = 0.35,
) -> SimulationResult:
    import math

    if not probabilities:
        raise ValueError("Attack path must contain at least one step")
    if any(not 0.0 <= p <= 1.0 for p in probabilities):
        raise ValueError("Each probability must be between 0 and 1")
    if trials <= 0:
        raise ValueError("Trials must be greater than zero")
    if not 0.0 <= correlation <= 1.0:
        raise ValueError("Correlation must be between 0 and 1")

    rng = random.Random(seed)
    successes = 0
    normal = __import__("statistics").NormalDist()

    thresholds = [
        normal.inv_cdf(min(max(p, 1e-12), 1 - 1e-12))
        for p in probabilities
    ]

    for _ in range(trials):
        shared_factor = rng.gauss(0, 1)
        path_success = True

        for probability, threshold in zip(probabilities, thresholds):
            if probability == 0.0:
                path_success = False
                continue

            if probability == 1.0:
                continue

            independent_factor = rng.gauss(0, 1)

            latent_score = (
                math.sqrt(correlation) * shared_factor
                + math.sqrt(1 - correlation) * independent_factor
            )

            if latent_score >= threshold:
                path_success = False

        if path_success:
            successes += 1

    return SimulationResult(
        trials=trials,
        successes=successes,
        success_probability=successes / trials,
        seed=seed,
    )

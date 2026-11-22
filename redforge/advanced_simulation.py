"""Reproducible hypothetical attack-path simulation and decision analysis.

No probability in this module is an observed exploitation rate unless a caller
explicitly supplies calibrated observations. Monte Carlo intervals quantify
sampling error, not uncertainty in the assumed probabilities.
"""
from __future__ import annotations

import math
import random
from statistics import NormalDist

NORMAL = NormalDist()


def _probabilities(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 50:
        raise ValueError('probabilities must contain 1 to 50 steps')
    if any(isinstance(p, bool) or not isinstance(p, (float, int)) or not math.isfinite(p) or not 0 <= p <= 1 for p in values):
        raise ValueError('probabilities must be finite values between 0 and 1')
    return [float(p) for p in values]


def _validate(trials, correlation):
    if isinstance(trials, bool) or not isinstance(trials, int) or not 100 <= trials <= 100000:
        raise ValueError('trials must be between 100 and 100000')
    if isinstance(correlation, bool) or not isinstance(correlation, (float, int)) or not math.isfinite(correlation) or not 0 <= correlation <= 1:
        raise ValueError('correlation must be between 0 and 1')


def simulate(probabilities, trials=5000, seed=42, correlation=0.35):
    """One-factor Gaussian copula with equicorrelated latent normal variables."""
    ps = _probabilities(probabilities)
    _validate(trials, correlation)
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError('seed must be an integer')
    rng = random.Random(seed)
    thresholds = [NORMAL.inv_cdf(p) if 0 < p < 1 else None for p in ps]
    shared_weight = math.sqrt(correlation)
    independent_weight = math.sqrt(1 - correlation)
    successes = 0
    for _ in range(trials):
        shared = rng.gauss(0, 1)
        passed = True
        for p, threshold in zip(ps, thresholds):
            if p == 0:
                passed = False
                break
            if p == 1:
                continue
            latent = shared_weight * shared + independent_weight * rng.gauss(0, 1)
            if latent > threshold:
                passed = False
                break
        successes += passed
    estimate = successes / trials
    z = 1.959963984540054
    denominator = 1 + z*z/trials
    midpoint = (estimate + z*z/(2*trials))/denominator
    halfwidth = z*math.sqrt(estimate*(1-estimate)/trials + z*z/(4*trials*trials))/denominator
    return {'seed': seed, 'trials': trials, 'successes': successes,
            'estimated_path_success': estimate,
            'monte_carlo_95pct_interval': [max(0, midpoint-halfwidth), min(1, midpoint+halfwidth)],
            'correlation': float(correlation),
            'model': 'One-factor Gaussian copula; correlation is latent-normal, not Bernoulli correlation',
            'warning': 'Hypothetical probabilities. Interval captures Monte Carlo sampling error only.'}


def sensitivity(probabilities, trials=5000, seed=42, correlation=0.35, delta=0.1):
    ps = _probabilities(probabilities)
    _validate(trials, correlation)
    if isinstance(delta, bool) or not isinstance(delta, (float, int)) or not math.isfinite(delta) or not 0 < delta <= 1:
        raise ValueError('delta must be in (0, 1]')
    baseline = simulate(ps, trials, seed, correlation)
    rows = []
    for i, p in enumerate(ps):
        reduced = ps.copy()
        reduced[i] = max(0, p - delta)
        result = simulate(reduced, trials, seed, correlation)
        rows.append({'step_index': i, 'baseline_step_probability': p,
                     'reduced_step_probability': reduced[i],
                     'estimated_path_success_after_change': result['estimated_path_success'],
                     'estimated_absolute_path_reduction': baseline['estimated_path_success'] - result['estimated_path_success']})
    rows.sort(key=lambda r: (-r['estimated_absolute_path_reduction'], r['step_index']))
    return {'baseline': baseline, 'step_sensitivity': rows, 'delta': float(delta),
            'methodology': 'Paired seeded scenarios for each step; effects are modeled, not observed'}


def beta_calibration(successes, failures, prior_alpha=1.0, prior_beta=1.0, draws=10000, seed=42):
    """Beta-binomial update for actual comparable binary outcomes supplied by caller."""
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (successes, failures)):
        raise ValueError('successes and failures must be nonnegative integers')
    if any(isinstance(v, bool) or not isinstance(v, (float, int)) or not math.isfinite(v) or v <= 0 for v in (prior_alpha, prior_beta)):
        raise ValueError('prior parameters must be positive and finite')
    if isinstance(draws, bool) or not isinstance(draws, int) or not 1000 <= draws <= 100000:
        raise ValueError('draws must be between 1000 and 100000')
    a, b = prior_alpha + successes, prior_beta + failures
    rng = random.Random(seed)
    samples = sorted(rng.betavariate(a, b) for _ in range(draws))
    return {'posterior_alpha': a, 'posterior_beta': b, 'posterior_mean': a/(a+b),
            'approximate_95pct_credible_interval': [samples[int(.025*draws)], samples[min(draws-1, int(.975*draws))]],
            'observations': successes + failures, 'seed': seed,
            'warning': 'Only valid for comparable, independently observed binary outcomes; scanner severity is not calibration data'}

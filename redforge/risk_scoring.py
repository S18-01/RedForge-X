"""Transparent, severity-based vulnerability priority scoring."""

import math

SEVERITY_SCORES = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 50.0,
    "low": 20.0,
    "informational": 0.0,
    "info": 0.0,
}


def calculate_risk_score(
    severity: str | None,
    cvss_score: float | None = None,
) -> dict:
    """Use CVSS when available, otherwise a labeled severity fallback."""
    normalized = (severity or "unknown").strip().lower()

    if cvss_score is not None:
        if not math.isfinite(cvss_score) or not 0 <= cvss_score <= 10:
            raise ValueError("CVSS score must be between 0 and 10")
        score = round(cvss_score * 10, 2)
        method = "cvss"
    else:
        score = SEVERITY_SCORES.get(normalized)
        method = "severity_fallback" if score is not None else "unscored"

    return {
        "risk_score": score,
        "severity": normalized,
        "cvss_score": cvss_score,
        "scoring_method": method,
    }

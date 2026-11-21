"""Evidence confidence scoring for correlated vulnerability findings."""

from collections.abc import Iterable


def calculate_evidence_confidence(sources: Iterable[str]) -> dict:
    """Score distinct scanner confirmation without rewarding repeated observations."""
    unique_sources = sorted({
        source.strip().lower()
        for source in sources
        if isinstance(source, str) and source.strip()
    })

    count = len(unique_sources)

    if count == 0:
        score = 0.0
        level = "unverified"
    elif count == 1:
        score = 0.60
        level = "moderate"
    elif count == 2:
        score = 0.85
        level = "high"
    else:
        score = 0.95
        level = "very_high"

    return {
        "confidence_score": score,
        "confidence_level": level,
        "independent_sources": count,
        "sources": unique_sources,
    }

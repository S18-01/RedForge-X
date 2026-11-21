import pytest

from redforge.confidence import calculate_evidence_confidence


@pytest.mark.parametrize(
    ("sources", "expected_score", "expected_level", "expected_count"),
    [
        ([], 0.0, "unverified", 0),
        (["trivy"], 0.60, "moderate", 1),
        (["trivy", "nessus"], 0.85, "high", 2),
        (["trivy", "nessus", "nuclei"], 0.95, "very_high", 3),
        (["trivy", "TRIVY", " trivy "], 0.60, "moderate", 1),
    ],
)
def test_evidence_confidence(
    sources, expected_score, expected_level, expected_count
):
    result = calculate_evidence_confidence(sources)

    assert result["confidence_score"] == expected_score
    assert result["confidence_level"] == expected_level
    assert result["independent_sources"] == expected_count


def test_sources_are_normalized_and_sorted():
    result = calculate_evidence_confidence(
        ["Nessus", "trivy", "TRIVY", "", " nuclei "]
    )

    assert result["sources"] == ["nessus", "nuclei", "trivy"]
    assert result["independent_sources"] == 3

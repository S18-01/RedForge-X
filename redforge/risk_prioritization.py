"""Deterministic triage ranking; not a prediction of exploitation."""


def prioritize_findings(findings: list[dict]) -> list[dict]:
    """Rank scored findings first, descending; unscored findings last."""
    return sorted(
        findings,
        key=lambda item: (
            item.get("risk_score") is None,
            -(item.get("risk_score") or 0),
            -(item.get("confidence_score") or 0),
            str(item.get("id", "")),
        ),
    )

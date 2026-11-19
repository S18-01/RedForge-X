from dataclasses import dataclass


@dataclass(frozen=True)
class Remediation:
    finding_id: str
    title: str
    host: str
    effort_hours: float
    estimated_risk_reduction: float


def prioritize_remediations(
    remediations: list[Remediation],
) -> list[dict]:
    """Rank candidate fixes by estimated risk reduction per hour.

    Risk reductions are input assumptions, not simulated outcomes.
    """
    results = []

    for fix in remediations:
        if fix.effort_hours <= 0:
            raise ValueError("Remediation effort must be positive")

        if not 0 <= fix.estimated_risk_reduction <= 1:
            raise ValueError(
                "Estimated risk reduction must be between 0 and 1"
            )

        score = (
            fix.estimated_risk_reduction / fix.effort_hours
        )

        results.append({
            "finding_id": fix.finding_id,
            "title": fix.title,
            "host": fix.host,
            "effort_hours": fix.effort_hours,
            "estimated_risk_reduction": fix.estimated_risk_reduction,
            "risk_reduction_per_hour": round(score, 6),
        })

    return sorted(
        results,
        key=lambda item: (
            -item["risk_reduction_per_hour"],
            item["finding_id"],
        ),
    )

"""Read-only remediation planning based on scanner findings, not verified outcomes."""
from collections import defaultdict


def build_remediation_plan(assessments: list[dict]) -> dict:
    """Group findings by host and scanner-supplied solution, without inventing effort.

    Each risk score is a prioritization index, not a probability or financial loss.
    A hypothetical 100% resolution of grouped findings gives an *upper bound* on
    score points removed, not a forecast of real-world risk reduction.
    """
    groups = defaultdict(list)
    for finding in assessments:
        host = str(finding.get('host_address') or 'unknown')
        solution = str(finding.get('scanner_solution') or '').strip()
        if solution:
            action = solution
            action_source = 'scanner_solution'
        else:
            action = str(finding.get('recommendation') or 'Investigate and validate remediation applicability.')
            action_source = 'generic_validation_guidance'
        groups[(host, action_source, action)].append(finding)

    actions = []
    for (host, source, action), findings in groups.items():
        scored = [float(f['risk_score']) for f in findings if isinstance(f.get('risk_score'), (int, float)) and not isinstance(f.get('risk_score'), bool)]
        ids = sorted(str(f.get('finding_id', '')) for f in findings)
        risk_points = round(sum(scored), 2)
        actions.append({
            'action_id': f'RA-{len(actions)+1:04d}',
            'host_address': host,
            'action': action,
            'action_source': source,
            'finding_ids': ids,
            'finding_count': len(findings),
            'scored_finding_count': len(scored),
            'highest_risk_score': max(scored) if scored else None,
            'risk_score_points_addressed': risk_points,
            'estimated_risk_reduction_points': risk_points,
            'estimate_assumption': 'Hypothetical complete resolution of grouped findings; not verified effectiveness',
            'effort_hours': None,
            'network_reachability_verified': False,
            'exploitability_verified': False,
        })
    actions.sort(key=lambda a: (-a['risk_score_points_addressed'], -(a['highest_risk_score'] or 0), -a['finding_count'], a['host_address'], a['action']))
    for index, action in enumerate(actions, 1):
        action['action_id'] = f'RA-{index:04d}'
        action['priority_rank'] = index
    total_points = round(sum(float(f['risk_score']) for f in assessments if isinstance(f.get('risk_score'), (int, float)) and not isinstance(f.get('risk_score'), bool)), 2)
    return {
        'finding_count': len(assessments),
        'action_count': len(actions),
        'baseline_risk_score_points': total_points,
        'methodology': 'Grouped by host and exact scanner solution (or generic validation guidance), ranked by summed risk-score points',
        'risk_reduction_disclaimer': 'Illustrative upper bound assuming full resolution. Scores are prioritization indices, not probabilities, monetary losses, or validated attack-path risk.',
        'effort_estimated': False,
        'actions': actions,
    }

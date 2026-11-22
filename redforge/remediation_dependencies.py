"""Deterministic remediation scheduling with prerequisite and budget constraints."""
from typing import Any


def plan_remediation(actions: list[dict[str, Any]], budget_hours: float | None = None) -> dict:
    if budget_hours is not None and (isinstance(budget_hours, bool) or budget_hours < 0):
        raise ValueError('budget_hours must be nonnegative')
    by_id = {}
    for action in actions:
        aid = str(action.get('action_id') or '')
        if not aid or aid in by_id:
            raise ValueError('Action IDs must be unique and nonempty')
        effort = action.get('effort_hours')
        if not isinstance(effort, (int, float)) or isinstance(effort, bool) or effort <= 0:
            raise ValueError(f'Positive effort_hours required for {aid}')
        benefit = action.get('estimated_risk_reduction_points')
        if not isinstance(benefit, (int, float)) or isinstance(benefit, bool) or benefit < 0:
            raise ValueError(f'Nonnegative estimated risk reduction required for {aid}')
        dependencies = action.get('depends_on') or []
        if not isinstance(dependencies, list) or any(not isinstance(d, str) for d in dependencies):
            raise ValueError(f'Invalid dependencies for {aid}')
        by_id[aid] = {'action_id': aid, 'effort_hours': float(effort),
                      'estimated_risk_reduction_points': float(benefit), 'depends_on': sorted(set(dependencies))}
    for aid, action in by_id.items():
        if aid in action['depends_on'] or any(d not in by_id for d in action['depends_on']):
            raise ValueError(f'Invalid prerequisite for {aid}')
    # Validate cycles independently of budget and ranking.
    visiting, visited = set(), set()
    def visit(aid):
        if aid in visiting:
            raise ValueError('Remediation dependency cycle')
        if aid in visited:
            return
        visiting.add(aid)
        for dependency in by_id[aid]['depends_on']:
            visit(dependency)
        visiting.remove(aid)
        visited.add(aid)
    for aid in sorted(by_id):
        visit(aid)
    chosen, remaining = [], set(by_id)
    spent = 0.0
    while remaining:
        eligible = [by_id[aid] for aid in remaining if set(by_id[aid]['depends_on']).issubset(set(chosen))
                    and (budget_hours is None or spent + by_id[aid]['effort_hours'] <= budget_hours + 1e-9)]
        if not eligible:
            break
        eligible.sort(key=lambda a: (-a['estimated_risk_reduction_points']/a['effort_hours'],
                                     -a['estimated_risk_reduction_points'], a['action_id']))
        best = eligible[0]
        chosen.append(best['action_id'])
        spent += best['effort_hours']
        remaining.remove(best['action_id'])
    return {'selected_actions': [by_id[aid] for aid in chosen],
            'deferred_action_ids': sorted(remaining), 'total_effort_hours': round(spent, 4),
            'hypothetical_risk_score_points_addressed': round(sum(by_id[aid]['estimated_risk_reduction_points'] for aid in chosen), 2),
            'methodology': 'Greedy benefit-per-hour ranking subject to prerequisites and budget; not globally optimal',
            'disclaimer': 'Risk-score points are hypothetical prioritization indices, not verified risk reduction'}

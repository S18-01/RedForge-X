"""Exact small-instance remediation optimization with dependency constraints."""
import math


def optimize(actions, budget_hours, max_actions=20):
    if isinstance(budget_hours, bool) or not isinstance(budget_hours, (float, int)) or not math.isfinite(budget_hours) or budget_hours < 0:
        raise ValueError('budget_hours must be finite and nonnegative')
    if not isinstance(actions, list) or len(actions) > max_actions:
        raise ValueError(f'actions must be a list of at most {max_actions} items')
    items = {}
    for action in actions:
        if not isinstance(action, dict):
            raise ValueError('Each action must be an object')
        aid = action.get('action_id')
        effort = action.get('effort_hours')
        benefit = action.get('estimated_risk_reduction_points')
        deps = action.get('depends_on', [])
        if not isinstance(aid, str) or not aid or aid in items:
            raise ValueError('Unique nonempty action_id required')
        if any(isinstance(v, bool) or not isinstance(v, (float, int)) or not math.isfinite(v) for v in (effort, benefit)) or effort <= 0 or benefit < 0:
            raise ValueError('Effort must be positive and benefit nonnegative finite numbers')
        if not isinstance(deps, list) or any(not isinstance(d, str) for d in deps) or len(set(deps)) != len(deps):
            raise ValueError('depends_on must be a list of unique action IDs')
        items[aid] = (float(effort), float(benefit), deps)
    for aid, (_, _, deps) in items.items():
        if aid in deps or any(d not in items for d in deps):
            raise ValueError('Unknown or self-referential dependency')
    visiting, visited = set(), set()
    def check(aid):
        if aid in visiting:
            raise ValueError('Dependency cycle')
        if aid in visited:
            return
        visiting.add(aid)
        for dep in items[aid][2]:
            check(dep)
        visiting.remove(aid)
        visited.add(aid)
    for aid in items:
        check(aid)
    ids = sorted(items)
    index = {aid: i for i, aid in enumerate(ids)}
    dependency_masks = [sum(1 << index[d] for d in items[aid][2]) for aid in ids]
    best_mask, best_benefit, best_effort = 0, 0.0, 0.0
    for mask in range(1 << len(ids)):
        effort = 0.0
        benefit = 0.0
        feasible = True
        for i, aid in enumerate(ids):
            if mask & (1 << i):
                if dependency_masks[i] & mask != dependency_masks[i]:
                    feasible = False
                    break
                effort += items[aid][0]
                if effort > budget_hours + 1e-9:
                    feasible = False
                    break
                benefit += items[aid][1]
        if feasible and (benefit > best_benefit + 1e-9 or (abs(benefit-best_benefit) <= 1e-9 and effort < best_effort - 1e-9)):
            best_mask, best_benefit, best_effort = mask, benefit, effort
    selected = [aid for i, aid in enumerate(ids) if best_mask & (1 << i)]
    return {'selected_action_ids': selected, 'deferred_action_ids': [aid for aid in ids if aid not in selected],
            'total_effort_hours': round(best_effort, 4),
            'hypothetical_risk_score_points_addressed': round(best_benefit, 4),
            'methodology': f'Exact exhaustive subset search, dependency-constrained, maximum {max_actions} actions',
            'warning': 'Benefits are additive hypothetical indices, not verified reductions; overlapping findings may double count'}

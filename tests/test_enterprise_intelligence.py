import pytest
from redforge.evidence_graph import analyze_paths
from redforge.remediation_dependencies import plan_remediation


def test_inferred_path_not_verified():
    result = analyze_paths([{'source':'internet','target':'app','state':'inferred'},
                            {'source':'app','target':'db','state':'verified','evidence_ids':['flow-1']}], ['internet'], ['db'])
    assert result['path_count'] == 1
    assert result['verified_path_count'] == 0
    assert result['paths'][0]['evidence_ids'] == ['flow-1']


def test_verified_chain_requires_evidence():
    with pytest.raises(ValueError):
        analyze_paths([{'source':'a','target':'b','state':'verified'}], ['a'], ['b'])


def test_verified_path():
    result = analyze_paths([{'source':'a','target':'b','state':'verified','evidence_ids':['e1']}], ['a'], ['b'])
    assert result['verified_path_count'] == 1


def test_cycles_are_bounded():
    result = analyze_paths([{'source':'a','target':'b'}, {'source':'b','target':'a'}, {'source':'b','target':'c'}], ['a'], ['c'])
    assert result['path_count'] == 1


def test_remediation_dependencies_and_budget():
    actions = [{'action_id':'patch','effort_hours':2,'estimated_risk_reduction_points':100,'depends_on':['inventory']},
               {'action_id':'inventory','effort_hours':1,'estimated_risk_reduction_points':0}]
    result = plan_remediation(actions, 3)
    assert [x['action_id'] for x in result['selected_actions']] == ['inventory','patch']
    assert result['hypothetical_risk_score_points_addressed'] == 100
    assert plan_remediation(actions, 1)['deferred_action_ids'] == ['patch']


def test_dependency_cycle_rejected():
    actions = [{'action_id':'a','effort_hours':1,'estimated_risk_reduction_points':1,'depends_on':['b']},
               {'action_id':'b','effort_hours':1,'estimated_risk_reduction_points':1,'depends_on':['a']}]
    with pytest.raises(ValueError, match='cycle'):
        plan_remediation(actions)


def test_invalid_budget_rejected():
    with pytest.raises(ValueError):
        plan_remediation([], -1)

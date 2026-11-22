from redforge.remediation_intelligence import build_remediation_plan


def finding(fid, host='a', risk=80, solution='Upgrade package'):
    return dict(finding_id=fid, host_address=host, risk_score=risk,
                scanner_solution=solution, recommendation='Validate and patch')


def test_grouping_same_host_and_solution():
    plan = build_remediation_plan([finding('1'), finding('2', risk=50), finding('3', host='b')])
    assert plan['action_count'] == 2
    assert plan['actions'][0]['finding_ids'] == ['1', '2']
    assert plan['actions'][0]['risk_score_points_addressed'] == 130


def test_different_solutions_are_not_merged():
    plan = build_remediation_plan([finding('1'), finding('2', solution='Disable service')])
    assert plan['action_count'] == 2


def test_unknown_risk_does_not_invent_score():
    plan = build_remediation_plan([finding('1', risk=None, solution='')])
    assert plan['baseline_risk_score_points'] == 0
    assert plan['actions'][0]['highest_risk_score'] is None
    assert plan['actions'][0]['effort_hours'] is None
    assert plan['actions'][0]['action_source'] == 'generic_validation_guidance'


def test_ranking_deterministic_and_not_verified():
    plan = build_remediation_plan([finding('low', risk=20), finding('high', host='b', risk=95)])
    assert plan['actions'][0]['host_address'] == 'b'
    assert plan['actions'][0]['priority_rank'] == 1
    assert plan['actions'][0]['exploitability_verified'] is False
    assert 'Hypothetical' in plan['actions'][0]['estimate_assumption']


def test_empty_plan():
    plan = build_remediation_plan([])
    assert plan['actions'] == []
    assert plan['baseline_risk_score_points'] == 0

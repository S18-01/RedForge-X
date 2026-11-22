import pytest
from fastapi.testclient import TestClient
from redforge.advanced_simulation import simulate, sensitivity, beta_calibration
from redforge.optimization import optimize
from fastapi import FastAPI
from redforge.advanced_simulation_api import router
app = FastAPI()
app.include_router(router)


def test_seed_reproducibility():
    assert simulate([.6, .4], 2000, 123) == simulate([.6, .4], 2000, 123)


def test_boundaries():
    assert simulate([1, 1], 100)['estimated_path_success'] == 1
    assert simulate([1, 0], 100)['estimated_path_success'] == 0


def test_single_step_marginal():
    assert abs(simulate([.3], 10000, 11, .7)['estimated_path_success'] - .3) < .03


def test_independent_path():
    assert abs(simulate([.5, .5], 15000, 2, 0)['estimated_path_success'] - .25) < .03


def test_invalid_input():
    with pytest.raises(ValueError):
        simulate([float('nan')])
    with pytest.raises(ValueError):
        simulate([.5], correlation=-.1)


def test_sensitivity_reduction():
    result = sensitivity([.8, .6], 5000, 42, .35, .2)
    assert len(result['step_sensitivity']) == 2
    assert all(r['estimated_absolute_path_reduction'] >= -0.025 for r in result['step_sensitivity'])


def test_calibration():
    result = beta_calibration(8, 2, draws=2000)
    assert result['posterior_mean'] == pytest.approx(.75)
    assert result['approximate_95pct_credible_interval'][0] < .75 < result['approximate_95pct_credible_interval'][1]


def test_exact_optimization_beats_greedy():
    actions = [
        {'action_id': 'a', 'effort_hours': 6, 'estimated_risk_reduction_points': 12},
        {'action_id': 'b', 'effort_hours': 5, 'estimated_risk_reduction_points': 9},
        {'action_id': 'c', 'effort_hours': 5, 'estimated_risk_reduction_points': 9},
    ]
    result = optimize(actions, 10)
    assert result['selected_action_ids'] == ['b', 'c']
    assert result['hypothetical_risk_score_points_addressed'] == 18


def test_dependencies():
    actions = [
        {'action_id': 'prereq', 'effort_hours': 2, 'estimated_risk_reduction_points': 0},
        {'action_id': 'fix', 'effort_hours': 2, 'estimated_risk_reduction_points': 20, 'depends_on': ['prereq']},
    ]
    assert optimize(actions, 2)['selected_action_ids'] == []
    assert optimize(actions, 4)['selected_action_ids'] == ['fix', 'prereq']


def test_cycle_rejected():
    with pytest.raises(ValueError):
        optimize([{'action_id': 'a', 'effort_hours': 1, 'estimated_risk_reduction_points': 1, 'depends_on': ['b']},
                  {'action_id': 'b', 'effort_hours': 1, 'estimated_risk_reduction_points': 1, 'depends_on': ['a']}], 10)


def test_api_routes():
    client = TestClient(app)
    assert client.post('/api/enterprise/simulation', json={'probabilities': [.5]}).status_code == 200
    assert client.post('/api/enterprise/sensitivity', json={'probabilities': [.5]}).status_code == 200
    assert client.post('/api/enterprise/calibration', json={'successes': 2, 'failures': 3}).status_code == 200
    assert client.post('/api/enterprise/optimize', json={'actions': [], 'budget_hours': 1}).status_code == 200
    assert client.post('/api/enterprise/simulation', json={'probabilities': [1.2]}).status_code == 422

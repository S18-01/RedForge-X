import pytest
from redforge.cloud_intelligence import analyze_iam, analyze_kubernetes, analyze_exposure, analyze_cloud


def test_iam_admin_and_role_edge():
    result = analyze_iam([{'name': 'analyst', 'policies': [{'Statement': [
        {'Effect': 'Allow', 'Action': '*', 'Resource': '*'},
        {'Effect': 'Allow', 'Action': 'sts:AssumeRole', 'Resource': 'arn:aws:iam::123456789012:role/reader'}]}]}])
    assert any(f['severity'] == 'critical' for f in result['findings'])
    assert result['relationships'][0]['state'] == 'inferred'


def test_iam_deny_does_not_create_allow_findings():
    result = analyze_iam([{'name': 'reader', 'policies': [{'Statement': {'Effect': 'Deny', 'Action': '*', 'Resource': '*'}}]}])
    assert not result['findings']


def test_iam_unresolved_policy_warns():
    result = analyze_iam([{'name': 'reader', 'attached_policy_names': ['unknown']}])
    assert result['warnings'] and not result['findings']


def test_k8s_binding_sensitive_permission():
    result = analyze_kubernetes([
        {'kind': 'ClusterRole', 'metadata': {'name': 'secret-reader'}, 'rules': [{'verbs': ['get'], 'resources': ['secrets']}]},
        {'kind': 'ClusterRoleBinding', 'metadata': {'name': 'bind'}, 'roleRef': {'kind': 'ClusterRole', 'name': 'secret-reader'},
         'subjects': [{'kind': 'ServiceAccount', 'name': 'app', 'namespace': 'prod'}]}
    ])
    assert len(result['findings']) == 1
    assert result['findings'][0]['asset'] == 'k8s:ServiceAccount:prod:app'
    assert result['relationships'][0]['state'] == 'observed'


def test_k8s_missing_role_is_warning_not_access():
    result = analyze_kubernetes([{'kind': 'RoleBinding', 'metadata': {'name': 'bind'},
        'roleRef': {'kind': 'Role', 'name': 'absent'}, 'subjects': [{'kind': 'User', 'name': 'bob'}]}])
    assert result['warnings'] and not result['findings']


def test_exposure_requires_evidence():
    with pytest.raises(ValueError, match='evidence_id'):
        analyze_exposure([{'id': 'loadbalancer', 'public': True}])


def test_exposure_does_not_claim_verified():
    result = analyze_exposure([{'id': 'lb', 'public': True, 'evidence_id': 'config:lb'}])
    assert result['relationships'][0]['state'] == 'inferred'


def test_combined_inventory():
    result = analyze_cloud([], {}, [], [{'id': 'lb', 'public': False}])
    assert result['summary'] == {'findings': 0, 'relationships': 0}


def test_duplicate_principal_rejected():
    with pytest.raises(ValueError, match='unique'):
        analyze_iam([{'name': 'a'}, {'name': 'a'}])

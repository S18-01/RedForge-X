from types import SimpleNamespace
from redforge.path_intelligence import build_exposure_assessments


def vulnerability(fid, severity, port=443, cvss=None, solution=''):
    return SimpleNamespace(finding_id=fid, host_address='example.invalid', title=fid,
                           port=port, protocol='tcp', severity=severity,
                           cvss_score=cvss, solution=solution)


def service(port=443):
    return SimpleNamespace(host_address='example.invalid', protocol='tcp', port=port)


def test_service_association_does_not_claim_exploitability():
    result = build_exposure_assessments([vulnerability('a', 'high')], [service()])[0]
    assert result['association'] == 'discovered_service'
    assert result['network_reachability_verified'] is False
    assert result['exploitability_verified'] is False


def test_package_finding_does_not_inherit_network_exposure():
    result = build_exposure_assessments([vulnerability('a', 'critical', port=0)], [service()])[0]
    assert result['association'] == 'host_or_package_only'


def test_risk_sorting_and_cvss():
    results = build_exposure_assessments([vulnerability('low', 'low'), vulnerability('high', 'high', cvss=9.8)], [])
    assert [r['finding_id'] for r in results] == ['high', 'low']
    assert results[0]['risk_score'] == 98


def test_unknown_severity_last():
    results = build_exposure_assessments([vulnerability('unknown', 'n/a'), vulnerability('low', 'low')], [])
    assert results[-1]['risk_score'] is None

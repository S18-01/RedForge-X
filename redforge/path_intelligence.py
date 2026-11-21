"""Evidence-linked attack surface triage, not exploitability verification."""
from redforge.risk_scoring import calculate_risk_score


def build_exposure_assessments(vulnerabilities, services):
    """Associate scanner findings with discovered services on the same asset.

    A service association does not establish external reachability or exploitability.
    """
    exposed = {(s.host_address, s.protocol.lower(), s.port) for s in services}
    output = []
    for v in vulnerabilities:
        try:
            risk = calculate_risk_score(v.severity, v.cvss_score)
        except (TypeError, ValueError):
            risk = calculate_risk_score(v.severity)
        service_match = (v.host_address, str(v.protocol).lower(), v.port) in exposed
        is_network_port = isinstance(v.port, int) and 0 < v.port <= 65535
        if service_match and is_network_port:
            association = 'discovered_service'
            recommendation = 'Validate service reachability and applicability; patch or mitigate the affected component.'
        else:
            association = 'host_or_package_only'
            recommendation = 'Validate affected package and deployment context; patch or mitigate if applicable.'
        output.append({
            'finding_id': v.finding_id,
            'host_address': v.host_address,
            'title': v.title,
            'port': v.port,
            'protocol': v.protocol,
            **risk,
            'association': association,
            'network_reachability_verified': False,
            'exploitability_verified': False,
            'recommendation': recommendation,
            'scanner_solution': v.solution or None,
        })
    output.sort(key=lambda x: (x['risk_score'] is None, -(x['risk_score'] or 0), x['host_address'], x['finding_id']))
    return output

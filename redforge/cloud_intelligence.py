"""Offline, read-only AWS IAM and Kubernetes RBAC inventory analysis.

All findings are static indicators, not proof of effective access or exploitability.
No cloud credentials, network calls, or permission evaluation are performed.
"""
from __future__ import annotations

import fnmatch
from typing import Any


def _list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _string_list(value: Any) -> list[str]:
    return [v for v in _list(value) if isinstance(v, str)]


def _finding(fid: str, asset: str, severity: str, title: str, evidence: str, *, details: dict | None = None) -> dict:
    return {'id': fid, 'asset': asset, 'severity': severity, 'title': title,
            'evidence_ids': [evidence], 'classification': 'static_configuration_indicator',
            'details': details or {}}


def analyze_iam(principals: list[dict], policies: dict[str, dict] | None = None) -> dict:
    """Inspect explicit inline/attached policy documents and trust policies.

    Policy documents can be in principal['policies'] or referenced by name in
    principal['attached_policy_names'] and supplied in policies. Does not resolve
    SCPs, permission boundaries, session policies, conditions or resource policies.
    """
    policies = policies or {}
    findings, edges, inventory, warnings = [], [], [], []
    seen = set()
    for index, principal in enumerate(principals):
        if not isinstance(principal, dict):
            raise ValueError(f'Principal {index} must be an object')
        name = principal.get('arn') or principal.get('name')
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError(f'Principal {index} requires unique arn or name')
        seen.add(name)
        docs = _list(principal.get('policies'))
        for policy_name in _string_list(principal.get('attached_policy_names')):
            if policy_name in policies:
                docs.append(policies[policy_name])
            else:
                warnings.append(f'{name}: attached policy {policy_name} was not supplied')
        inventory.append({'principal': name, 'policy_documents_supplied': len(docs)})
        for pidx, doc in enumerate(docs):
            if not isinstance(doc, dict):
                raise ValueError(f'{name}: policy {pidx} must be an object')
            for sidx, stmt in enumerate(_list(doc.get('Statement'))):
                if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                    continue
                actions = _string_list(stmt.get('Action'))
                resources = _string_list(stmt.get('Resource'))
                evidence = f'iam:{name}:policy:{pidx}:statement:{sidx}'
                if '*' in actions and '*' in resources:
                    findings.append(_finding(f'IAM-{len(findings)+1:04}', name, 'critical',
                        'Unrestricted action and resource wildcards', evidence))
                elif '*' in resources and any(a.lower() in ('iam:*', 'sts:*') for a in actions):
                    findings.append(_finding(f'IAM-{len(findings)+1:04}', name, 'high',
                        'Broad IAM or STS action wildcard', evidence, details={'actions': actions}))
                if any(fnmatch.fnmatchcase('iam:PassRole'.lower(), a.lower()) for a in actions):
                    findings.append(_finding(f'IAM-{len(findings)+1:04}', name, 'medium',
                        'PassRole allowed in supplied policy statement', evidence,
                        details={'resources': resources, 'conditions_present': bool(stmt.get('Condition'))}))
                if any(fnmatch.fnmatchcase('sts:AssumeRole'.lower(), a.lower()) for a in actions):
                    for target in resources:
                        if target != '*' and not any(c in target for c in '*?'):
                            edges.append({'source': name, 'target': target, 'state': 'inferred',
                                          'evidence_ids': [evidence], 'relationship': 'assume_role_policy_allows'})
                        else:
                            warnings.append(f'{name}: AssumeRole resource is wildcard; no concrete target edge inferred')
        trust = principal.get('trust_policy')
        if trust is not None:
            if not isinstance(trust, dict):
                raise ValueError(f'{name}: trust_policy must be an object')
            for sidx, stmt in enumerate(_list(trust.get('Statement'))):
                if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                    continue
                principal_spec = stmt.get('Principal')
                aws_principals = _string_list(principal_spec.get('AWS')) if isinstance(principal_spec, dict) else _string_list(principal_spec)
                if '*' in aws_principals and not stmt.get('Condition'):
                    findings.append(_finding(f'IAM-{len(findings)+1:04}', name, 'high',
                        'Trust policy allows wildcard AWS principal without conditions',
                        f'iam:{name}:trust:{sidx}'))
    return {'principals': inventory, 'findings': findings, 'relationships': edges, 'warnings': warnings,
            'scope': 'offline policy-document indicators; not effective IAM permissions or verified role assumption'}


SENSITIVE_VERBS = {'*', 'impersonate', 'bind', 'escalate'}
SENSITIVE_RESOURCES = {'secrets', 'serviceaccounts/token', 'pods/exec', 'clusterrolebindings'}


def analyze_kubernetes(objects: list[dict]) -> dict:
    """Inspect Kubernetes JSON objects or already parsed YAML objects.

    RoleBindings grant only namespaced access; ClusterRoleBindings are cluster-wide.
    Does not evaluate admission controls, aggregated roles, or runtime authorization.
    """
    roles, bindings, findings, edges, warnings = {}, [], [], [], []
    for index, obj in enumerate(objects):
        if not isinstance(obj, dict):
            raise ValueError(f'Kubernetes object {index} must be an object')
        kind, metadata = obj.get('kind'), obj.get('metadata') or {}
        if not isinstance(metadata, dict):
            raise ValueError(f'Kubernetes object {index} metadata must be an object')
        name = metadata.get('name')
        if not isinstance(kind, str) or not isinstance(name, str) or not name:
            raise ValueError(f'Kubernetes object {index} requires kind and metadata.name')
        namespace = metadata.get('namespace') or 'default'
        if kind in ('Role', 'ClusterRole'):
            roles[(kind, namespace if kind == 'Role' else '*', name)] = obj
        elif kind in ('RoleBinding', 'ClusterRoleBinding'):
            bindings.append((kind, namespace, name, obj))
    for kind, namespace, name, binding in bindings:
        ref = binding.get('roleRef') or {}
        if not isinstance(ref, dict):
            raise ValueError(f'Invalid roleRef on {name}')
        role_kind, role_name = ref.get('kind'), ref.get('name')
        role = roles.get((role_kind, namespace if role_kind == 'Role' else '*', role_name))
        if role is None:
            warnings.append(f'{kind}/{namespace}/{name}: referenced role {role_kind}/{role_name} not supplied')
            continue
        rules = _list(role.get('rules'))
        for subject in _list(binding.get('subjects')):
            if not isinstance(subject, dict):
                continue
            subject_kind, subject_name = subject.get('kind'), subject.get('name')
            if not isinstance(subject_name, str) or not subject_name:
                continue
            subject_ns = subject.get('namespace') or namespace
            subject_id = f'k8s:{subject_kind}:{subject_ns if subject_kind == "ServiceAccount" else "*"}:{subject_name}'
            role_id = f'k8s:{role_kind}:{namespace if role_kind == "Role" else "*"}:{role_name}'
            evidence = f'k8s:{kind}:{namespace}:{name}'
            edges.append({'source': subject_id, 'target': role_id, 'state': 'observed',
                          'evidence_ids': [evidence], 'relationship': 'rbac_binding'})
            for rule_index, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    continue
                verbs = set(_string_list(rule.get('verbs')))
                resources = set(_string_list(rule.get('resources')))
                if '*' in verbs and '*' in resources:
                    severity, title = 'critical', 'Wildcard verbs and resources granted by RBAC binding'
                elif verbs & SENSITIVE_VERBS:
                    severity, title = 'high', 'Sensitive RBAC verb granted by binding'
                elif resources & SENSITIVE_RESOURCES and verbs & {'get', 'list', 'watch', 'create', 'update', 'patch', 'delete'}:
                    severity, title = 'high', 'Sensitive Kubernetes resource access granted'
                else:
                    continue
                findings.append(_finding(f'K8S-{len(findings)+1:04}', subject_id, severity,
                    title, f'{evidence}:rule:{rule_index}', details={'verbs': sorted(verbs),
                    'resources': sorted(resources), 'scope': 'cluster' if kind == 'ClusterRoleBinding' else namespace}))
    return {'findings': findings, 'relationships': edges, 'warnings': warnings,
            'scope': 'offline RBAC configuration indicators; not effective Kubernetes authorization'}


def analyze_exposure(resources: list[dict]) -> dict:
    """Identify explicit public exposure configuration from supplied normalized inventory.

    Input records: {id, kind, public: bool, evidence_id, principal?: str}.
    A public flag is caller supplied and does not verify internet reachability.
    """
    findings, edges = [], []
    seen = set()
    for index, item in enumerate(resources):
        if not isinstance(item, dict) or not isinstance(item.get('id'), str) or not item['id']:
            raise ValueError(f'Resource {index} requires id')
        rid = item['id']
        if rid in seen:
            raise ValueError(f'Duplicate resource id {rid}')
        seen.add(rid)
        if not isinstance(item.get('public'), bool):
            raise ValueError(f'Resource {rid} requires explicit boolean public')
        if item['public']:
            evidence = item.get('evidence_id')
            if not isinstance(evidence, str) or not evidence:
                raise ValueError(f'Public resource {rid} requires evidence_id')
            findings.append(_finding(f'EXP-{len(findings)+1:04}', rid, 'medium',
                'Resource marked publicly exposed in supplied inventory', evidence,
                details={'kind': item.get('kind', 'unknown')}))
            edges.append({'source': 'internet', 'target': rid, 'state': 'inferred',
                          'evidence_ids': [evidence], 'relationship': 'declared_public_exposure'})
    return {'findings': findings, 'relationships': edges,
            'scope': 'declared public exposure; network reachability not tested'}


def analyze_cloud(principals: list[dict], policies: dict[str, dict], kubernetes_objects: list[dict], resources: list[dict]) -> dict:
    iam = analyze_iam(principals, policies)
    k8s = analyze_kubernetes(kubernetes_objects)
    exposure = analyze_exposure(resources)
    edges = iam['relationships'] + k8s['relationships'] + exposure['relationships']
    return {'iam': iam, 'kubernetes': k8s, 'exposure': exposure,
            'evidence_graph_edges': edges,
            'summary': {'findings': sum(len(x['findings']) for x in (iam, k8s, exposure)),
                        'relationships': len(edges)},
            'limitations': ['Indicators are not confirmed vulnerabilities',
                            'Inferred/observed edges do not establish exploitable paths',
                            'No live cloud access or active security testing']}

"""Conservative evidence-backed attack-path analysis for authorized inventory.

A path is verified only when every supplied edge is independently marked verified.
Scanner co-location alone never creates an attack edge.
"""
from collections import defaultdict, deque
from typing import Any

VALID_STATES = {'observed', 'inferred', 'verified'}


def analyze_paths(edges: list[dict[str, Any]], sources: list[str], targets: list[str], max_depth: int = 8, max_paths: int = 100) -> dict:
    if not 1 <= max_depth <= 20 or not 1 <= max_paths <= 1000:
        raise ValueError('Invalid path search limits')
    graph = defaultdict(list)
    for index, edge in enumerate(edges):
        source, target = str(edge.get('source') or ''), str(edge.get('target') or '')
        if not source or not target or source == target:
            raise ValueError(f'Invalid edge at index {index}')
        state = str(edge.get('state') or 'inferred')
        if state not in VALID_STATES:
            raise ValueError(f'Invalid evidence state at index {index}')
        evidence = edge.get('evidence_ids') or []
        if not isinstance(evidence, list) or not all(isinstance(x, str) and x for x in evidence):
            raise ValueError(f'Invalid evidence IDs at index {index}')
        if state == 'verified' and not evidence:
            raise ValueError(f'Verified edge requires evidence at index {index}')
        graph[source].append({'source': source, 'target': target, 'state': state, 'evidence_ids': sorted(set(evidence)), 'control_id': edge.get('control_id')})
    for source in graph:
        graph[source].sort(key=lambda e: (e['target'], e['state'], str(e['control_id'])))
    target_set = set(targets)
    queue = deque((source, [source], []) for source in sorted(set(sources)) if source)
    results = []
    while queue and len(results) < max_paths:
        node, nodes, path_edges = queue.popleft()
        if node in target_set and path_edges:
            verified = all(e['state'] == 'verified' for e in path_edges)
            results.append({'nodes': nodes, 'edges': path_edges, 'verified': verified,
                            'classification': 'verified_evidence_chain' if verified else 'candidate_path',
                            'evidence_ids': sorted({eid for e in path_edges for eid in e['evidence_ids']})})
            continue
        if len(path_edges) >= max_depth:
            continue
        for edge in graph[node]:
            if edge['target'] not in nodes:
                queue.append((edge['target'], nodes + [edge['target']], path_edges + [edge]))
    return {'paths': results, 'path_count': len(results),
            'verified_path_count': sum(p['verified'] for p in results),
            'truncated': bool(queue), 'scope': 'supplied evidence graph only; no active network verification'}

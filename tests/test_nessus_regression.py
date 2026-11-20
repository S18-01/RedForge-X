from pathlib import Path

from redforge.nessus_parser import parse_nessus
from redforge.normalizer import normalize_nessus


def test_nessus_sample_parses():
    findings, digest = parse_nessus(Path("data/sample/nessus.nessus"))
    assert findings
    assert len(digest) == 64


def test_normalized_finding_identity_is_stable():
    findings, _ = parse_nessus(Path("data/sample/nessus.nessus"))
    first = normalize_nessus(findings[0])
    second = normalize_nessus(findings[0])
    assert first.finding_id == second.finding_id


def test_normalized_cves_are_unique_and_uppercase():
    findings, _ = parse_nessus(Path("data/sample/nessus.nessus"))
    normalized = normalize_nessus(findings[0])
    assert normalized.cves == sorted(set(normalized.cves))
    assert all(cve == cve.upper() for cve in normalized.cves)

from redforge.nuclei_parser import parse_nuclei
from redforge.normalizer import normalize_nuclei


def test_nuclei_normalization_preserves_vulnerability_details():
    findings, _ = parse_nuclei("data/sample/nuclei.jsonl")
    normalized = [normalize_nuclei(finding) for finding in findings]

    assert len(normalized) == 2

    first, second = normalized

    assert first.plugin_id == "NUCLEI:CVE-2021-41773"
    assert first.host_address == "192.0.2.10"
    assert first.port == 443
    assert first.protocol == "tcp"
    assert first.severity == "high"
    assert first.cves == ["CVE-2021-41773"]
    assert "path-traversal" in first.evidence

    assert second.plugin_id == "NUCLEI:exposed-admin-panel"
    assert second.host_address == "192.0.2.20"
    assert second.port == 8080
    assert second.severity == "medium"
    assert second.cves == []


def test_nuclei_normalization_generates_stable_finding_ids():
    findings, _ = parse_nuclei("data/sample/nuclei.jsonl")

    first_result = [normalize_nuclei(f) for f in findings]
    second_result = [normalize_nuclei(f) for f in findings]

    assert [f.finding_id for f in first_result] == [
        f.finding_id for f in second_result
    ]

    assert len({f.finding_id for f in first_result}) == 2
    assert all(len(f.finding_id) == 64 for f in first_result)

import json

import pytest

from redforge.nuclei_parser import parse_nuclei


def test_nuclei_sample_parses_two_findings():
    findings, digest = parse_nuclei("data/sample/nuclei.jsonl")

    assert len(findings) == 2
    assert len(digest) == 64

    first, second = findings

    assert first.host_address == "192.0.2.10"
    assert first.port == 443
    assert first.severity == "high"
    assert first.cves == ["CVE-2021-41773"]

    assert second.host_address == "192.0.2.20"
    assert second.port == 8080
    assert second.severity == "medium"
    assert second.cves == []


def test_nuclei_rejects_invalid_json(tmp_path):
    sample = tmp_path / "invalid.jsonl"
    sample.write_text('{"template-id":', encoding="utf-8")

    with pytest.raises(ValueError, match="line 1"):
        parse_nuclei(sample)


def test_nuclei_rejects_unsupported_scheme(tmp_path):
    sample = tmp_path / "unsupported.jsonl"
    sample.write_text(
        json.dumps({
            "template-id": "test-template",
            "host": "ftp://192.0.2.30",
            "info": {
                "name": "Test finding",
                "severity": "low",
            },
        }),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="HTTP/HTTPS"):
        parse_nuclei(sample)


def test_nuclei_normalizes_cves_and_severity(tmp_path):
    sample = tmp_path / "normalized.jsonl"
    sample.write_text(
        json.dumps({
            "template-id": "test-template",
            "matched-at": "https://EXAMPLE.COM/test",
            "info": {
                "name": "Test finding",
                "severity": "INFO",
                "classification": {
                    "cve-id": [
                        "cve-2021-41773",
                        "CVE-2021-41773",
                    ]
                },
            },
        }),
        encoding="utf-8",
    )

    findings, _ = parse_nuclei(sample)

    assert len(findings) == 1
    assert findings[0].host_address == "example.com"
    assert findings[0].severity == "informational"
    assert findings[0].cves == ["CVE-2021-41773"]

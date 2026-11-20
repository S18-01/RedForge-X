import pytest

from redforge.correlation import canonical_fingerprint


def test_same_vulnerability_across_scanners():
    nessus = canonical_fingerprint(
        "192.168.1.10", "tcp/443", "CVE-2021-41773"
    )
    nuclei = canonical_fingerprint(
        "192.168.1.10", "tcp/443", "CVE-2021-41773"
    )
    assert nessus == nuclei


def test_identity_normalization():
    first = canonical_fingerprint(
        " EXAMPLE.COM ", " TCP/443 ", "cve-2021-41773"
    )
    second = canonical_fingerprint(
        "example.com", "tcp/443", "CVE-2021-41773"
    )
    assert first == second


def test_different_components_remain_separate():
    first = canonical_fingerprint(
        "192.168.1.10", "tcp/443", "CVE-2021-41773"
    )
    second = canonical_fingerprint(
        "192.168.1.10", "tcp/8443", "CVE-2021-41773"
    )
    assert first != second


def test_different_vulnerabilities_remain_separate():
    first = canonical_fingerprint(
        "192.168.1.10", "tcp/443", "CVE-2021-41773"
    )
    second = canonical_fingerprint(
        "192.168.1.10", "tcp/443", "CVE-2022-0778"
    )
    assert first != second


@pytest.mark.parametrize(
    "host,component,vulnerability",
    [
        ("", "tcp/443", "CVE-2021-41773"),
        ("192.168.1.10", "", "CVE-2021-41773"),
        ("192.168.1.10", "tcp/443", ""),
    ],
)
def test_empty_identity_rejected(host, component, vulnerability):
    with pytest.raises(ValueError):
        canonical_fingerprint(host, component, vulnerability)

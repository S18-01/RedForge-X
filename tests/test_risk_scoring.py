"""Tests for vulnerability risk scoring."""

import pytest

from redforge.risk_scoring import calculate_risk_score


def test_critical_severity():
    result = calculate_risk_score("critical")
    assert result["risk_score"] == 95
    assert result["scoring_method"] == "severity_fallback"


def test_high_severity():
    assert calculate_risk_score("high")["risk_score"] == 80


def test_medium_severity():
    assert calculate_risk_score("medium")["risk_score"] == 50


def test_low_severity():
    assert calculate_risk_score("low")["risk_score"] == 20


def test_informational_severity():
    assert calculate_risk_score("informational")["risk_score"] == 0


def test_cvss_overrides_severity_fallback():
    result = calculate_risk_score("critical", 9.8)
    assert result["risk_score"] == 98
    assert result["scoring_method"] == "cvss"


def test_severity_is_case_insensitive():
    assert calculate_risk_score(" HIGH ")["risk_score"] == 80


def test_unknown_severity_remains_unscored():
    result = calculate_risk_score(None)
    assert result["risk_score"] is None
    assert result["scoring_method"] == "unscored"


@pytest.mark.parametrize("invalid", [-1, 10.1, float("nan"), float("inf")])
def test_invalid_cvss_rejected(invalid):
    with pytest.raises(ValueError):
        calculate_risk_score("high", invalid)

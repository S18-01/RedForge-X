from redforge.risk_prioritization import prioritize_findings


def test_risk_order_and_unscored_last():
    records = [{"id": "a", "risk_score": None}, {"id": "b", "risk_score": 20}, {"id": "c", "risk_score": 95}]
    assert [r["id"] for r in prioritize_findings(records)] == ["c", "b", "a"]


def test_confidence_breaks_equal_risk_ties():
    records = [{"id": "a", "risk_score": 80, "confidence_score": 0.6}, {"id": "b", "risk_score": 80, "confidence_score": 0.85}]
    assert [r["id"] for r in prioritize_findings(records)] == ["b", "a"]
    assert records[0]["risk_score"] == 80


def test_empty_list():
    assert prioritize_findings([]) == []

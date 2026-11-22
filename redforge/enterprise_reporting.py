"""Offline scenario forecasting and portable security-report exports.

Forecasts are illustrative assumptions, not measured incidents or predictions.
"""
import csv
import io
import math
from datetime import datetime, timezone


def forecast(initial_risk: float, monthly_growth: float, monthly_reduction: float, months: int):
    if not all(math.isfinite(v) for v in (initial_risk, monthly_growth, monthly_reduction)):
        raise ValueError('Inputs must be finite')
    if not 0 <= initial_risk <= 100 or not -1 <= monthly_growth <= 1 or not 0 <= monthly_reduction <= 100 or not 1 <= months <= 60:
        raise ValueError('Inputs outside supported ranges')
    risk = initial_risk
    rows = [{'month': 0, 'modeled_risk': round(risk, 3)}]
    for month in range(1, months + 1):
        risk = min(100.0, max(0.0, risk * (1 + monthly_growth) - monthly_reduction))
        rows.append({'month': month, 'modeled_risk': round(risk, 3)})
    return {'model': 'deterministic-scenario', 'units': 'relative risk-score points (0-100)', 'assumptions': {'monthly_growth': monthly_growth, 'monthly_reduction_points': monthly_reduction}, 'verified_prediction': False, 'series': rows}


def export_findings(findings: list[dict], format: str):
    if format not in {'csv', 'json'}:
        raise ValueError('Unsupported format')
    if len(findings) > 5000:
        raise ValueError('Too many findings')
    columns = ('id', 'asset', 'severity', 'title', 'evidence', 'status')
    rows = [{k: str(item.get(k, ''))[:2000] for k in columns} for item in findings]
    if format == 'json':
        return {'generated_at': datetime.now(timezone.utc).isoformat(), 'source': 'user-supplied report data', 'verified': False, 'findings': rows}
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=columns)
    writer.writeheader()
    # Protect spreadsheet viewers from formula injection.
    for row in rows:
        writer.writerow({key: "'" + value if value.lstrip().startswith(('=', '+', '-', '@', '\t', '\r')) else value for key, value in row.items()})
    return stream.getvalue()

#!/usr/bin/env python3
"""Daily threat check for RedForge X.

1. Downloads today's CISA KEV and FIRST EPSS feeds and rebuilds the intel file.
2. Re-checks every imported finding against it.
3. Tells you (Slack / Teams / any webhook) only about threats that are new since the last run.

Run it from the project folder, once a day (Windows Task Scheduler, cron or a CI schedule):

    python scripts/daily_alerts.py --webhook-env SLACK_WEBHOOK_URL
    python scripts/daily_alerts.py --dry-run          # print what it would send, change nothing
    python scripts/daily_alerts.py --baseline         # first run: remember today's state, send nothing

It needs the same database settings as the API (POSTGRES_PASSWORD, REDFORGE_DB_HOST, REDFORGE_DB_PORT).
"""
import argparse
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

KEV_URL = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def fetch(url):
    if not url.startswith("https://"):
        raise ValueError("Only https URLs are allowed")
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 (https enforced above)
        return response.read()


def refresh_intel(out_path):
    import gzip

    from rfbench import intel as intel_mod

    table = dict(intel_mod.load(out_path).table) if out_path.exists() else {}  # keeps Metasploit flags
    with tempfile.TemporaryDirectory() as tmp:
        kev_file = Path(tmp) / "kev.csv"
        epss_file = Path(tmp) / "epss.csv"
        kev_file.write_bytes(fetch(KEV_URL))
        epss_file.write_bytes(gzip.decompress(fetch(EPSS_URL)))
        rows = intel_mod.import_epss(epss_file, table) + intel_mod.import_kev(kev_file, table)
    intel_mod.write(out_path, table)
    return len(table), rows


def load_rows():
    from redforge.database import SessionLocal
    from redforge.pg_models import VulnerabilityRecord
    from redforge.plan_api import _row

    with SessionLocal() as db:
        return [_row(v) for v in db.query(VulnerabilityRecord).all()]


def post_webhook(url, text):
    if not url.startswith("https://"):
        raise ValueError("Webhook must be an https URL")
    if len(text) > 1900:  # Discord rejects messages over 2,000 characters
        text = text[:1850].rstrip() + "\n...(shortened) Open the dashboard for the full list."
    body = json.dumps({"text": text, "content": text}).encode("utf-8")  # Slack/Teams use text, Discord uses content
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "RedForgeX-alerts/1.0"},
                                     method="POST")  # Discord blocks the default Python-urllib agent with 403
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 (https enforced above)
        return response.status


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--intel", default=str(ROOT / "intel.csv"), help="intel CSV to refresh and use")
    ap.add_argument("--state", default=str(ROOT / "alert_state.json"), help="remembers what you were already told")
    ap.add_argument("--webhook-env", default="REDFORGE_ALERT_WEBHOOK", help="env var holding the webhook URL")
    ap.add_argument("--skip-download", action="store_true", help="use the intel file as it is")
    ap.add_argument("--dry-run", action="store_true", help="print the message; do not send or save anything")
    ap.add_argument("--baseline", action="store_true", help="save today's state without notifying")
    ap.add_argument("--test-webhook", action="store_true", help="send one test message to the webhook and stop")
    args = ap.parse_args()

    if args.test_webhook:
        url = os.environ.get(args.webhook_env, "")
        if not url:
            sys.exit(f"no webhook set in ${args.webhook_env}")
        print(f"webhook responded {post_webhook(url, 'RedForge X test: daily threat alerts are connected.')}")
        return

    intel_path = Path(args.intel)
    state_path = Path(args.state)

    if not args.skip_download:
        cves, rows = refresh_intel(intel_path)
        print(f"intel refreshed: {cves} CVEs ({rows} feed rows)")
    elif not intel_path.exists():
        sys.exit(f"intel file not found: {intel_path}")

    from rfbench.alerts import compute_alerts, format_message
    from rfbench.config import Config

    cfg = Config.load(intel_path=str(intel_path))
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else None
    result = compute_alerts(load_rows(), cfg, state=state)
    summary = result["summary"]
    print(f"{summary['active_threats']} active threats ({summary['known_exploited']} known exploited), "
          f"{summary['new_since_last_run']} new since last run, {summary['cves_checked']} CVEs checked")

    message = format_message(result["new"])
    if args.dry_run:
        print("--- message (dry run) ---")
        print(message)
        return
    if result["new"] and not args.baseline:
        url = os.environ.get(args.webhook_env, "")
        if url:
            print(f"webhook responded {post_webhook(url, message)}")
        else:
            print(f"(no webhook set in ${args.webhook_env}; printing instead)")
            print(message)
    state_path.write_text(json.dumps(result["state"], indent=2), encoding="utf-8")
    print(f"state saved to {state_path}")


if __name__ == "__main__":
    main()

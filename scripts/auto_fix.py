#!/usr/bin/env python3
"""Apply the SAFE fixes automatically; explain the risky ones.

    python scripts/auto_fix.py                       # show which fixes are automatic and which need a person
    python scripts/auto_fix.py --apply --all-safe    # build patched copies of images for every safe fix, rescan
    python scripts/auto_fix.py --apply --fix "pkgset:vulnerables/web-dvwa:php7.0"   # just one fix

By default it never changes a running system. It builds <image>:redforge-patched, rescans it with Trivy and writes
fix_report.json. You test the new image and deploy it yourself, or add --deploy --container NAME [--health-url URL] to swap one
running container (old one kept stopped as a backup; automatic rollback if the new one is unhealthy). Needs Docker; Trivy is used if installed.
Same database settings as the API (POSTGRES_PASSWORD, REDFORGE_DB_HOST, REDFORGE_DB_PORT).
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_rows():
    from redforge.database import SessionLocal
    from redforge.pg_models import VulnerabilityRecord
    from redforge.plan_api import _row

    with SessionLocal() as db:
        return [_row(v) for v in db.query(VulnerabilityRecord).all()]


def build_items(rows):
    from rfbench.config import Config
    from rfbench.dbadapter import findings_from_rows
    from rfbench.startup import build_fixes

    cfg = Config.load(intel_path=os.environ.get("REDFORGE_INTEL") or None)
    return build_fixes(findings_from_rows(rows, cfg), cfg)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="actually build patched images (default: only show the plan)")
    ap.add_argument("--all-safe", action="store_true", help="with --apply: every automatic fix")
    ap.add_argument("--fix", action="append", default=[], help="with --apply: one fix id (repeatable)")
    ap.add_argument("--deploy", action="store_true", help="after building, swap one running container for the patched image")
    ap.add_argument("--container", help="with --deploy: name of the running container to replace")
    ap.add_argument("--health-url", help="with --deploy: http(s) URL that must answer before the swap is kept")
    ap.add_argument("--allow-unverified", action="store_true", help="with --deploy: deploy even if Trivy could not rescan")
    ap.add_argument("--yes", action="store_true", help="skip the typed confirmation")
    ap.add_argument("--report", default="fix_report.json")
    args = ap.parse_args(argv)

    from rfbench.remediate import apply_fix, classify, deploy_fix

    items = build_items(load_rows())
    auto = [i for i in items if classify(i)["mode"] == "auto"]
    print(f"{len(items)} fixes: {len(auto)} can be applied automatically, {len(items) - len(auto)} need a person.\n")
    for i in items[:25]:
        c = classify(i)
        print(f"  [{'AUTO  ' if c['mode'] == 'auto' else 'MANUAL'}] {i.title}\n           {c['reason']}\n           id: {i.id}")
    if not args.apply:
        print("\nDry run. Add --apply --all-safe (or --fix ID) to build patched images.")
        return 0
    if not args.all_safe and not args.fix:
        print("\nNothing applied: pass --all-safe or --fix ID with --apply.")
        return 2
    chosen = auto if args.all_safe else [i for i in items if i.id in set(args.fix)]
    if not chosen:
        print("\nNo matching fixes.")
        return 2
    if args.deploy and (len(chosen) != 1 or not args.container):
        print("\n--deploy needs exactly one --fix ID and --container NAME.")
        return 2
    report = []
    for i in chosen:
        print(f"\nApplying: {i.title}")
        r = apply_fix(i)
        print(f"  -> {r['status']}: {r['detail']}")
        report.append(r)
        if args.deploy:
            if r["status"] == "built_not_verified" and not args.allow_unverified:
                print("  -> not deployed: Trivy could not rescan the new image. Install Trivy or pass --allow-unverified.")
            elif r["status"] in ("built_and_verified", "built_not_verified"):
                if not args.yes and input(f"  Type the container name ({args.container}) to replace it with {r['patched_image']}: ").strip() != args.container:
                    print("  -> cancelled, nothing deployed.")
                    continue
                d = deploy_fix(r, args.container, args.health_url)
                print(f"  -> deploy {d['status']}: {d['detail']}")
                report.append(d)
    Path(args.report).write_text(json.dumps(report, indent=2), encoding="utf-8")
    deployed = any(r["status"] == "deployed" for r in report)
    print(f"\nReport written to {args.report}." + ("" if deployed else " Nothing was deployed."))
    return 0 if all(r["status"] in ("built_and_verified", "built_not_verified", "built_partial", "skipped", "deployed") for r in report) else 1


if __name__ == "__main__":
    sys.exit(main())

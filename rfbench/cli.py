"""rfbench command line interface."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import startup as startup_mod
from . import __version__, bench as bench_mod, exporters, snapshot as snap_mod, intel as intel_mod, ledger, msf as msf_mod, report as report_mod, verify as verify_mod
from .analysis import Analysis
from .config import Config
from . import db as db_mod
from .db import Store
from .engagement import Engagement, EngagementError
from .fixes import min_effort_cut, plan as plan_fn, whatif as whatif_fn
from .ingest import ingest
from .models import LEVEL_NAME
from .voi import next_checks

EXAMPLE_DIR = Path(__file__).parent / "examples" / "lab"


def common(p):
    p.add_argument("--db", default="redforge.db", help="SQLite database (default: redforge.db)")
    p.add_argument("-e", "--engagement", default="engagement.yaml", help="engagement file (default: engagement.yaml)")
    p.add_argument("--intel", help="intel CSV (cve,cvss,epss,kev,msf); default: bundled illustrative sample")
    p.add_argument("--runs", type=int, help="Monte Carlo runs per persona")
    p.add_argument("--seed", type=int, help="random seed")
    p.add_argument("--rho", type=float, help="exploit-success correlation 0..1")


def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    w = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * x for x in w))
    for r in rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)))


def pct(t):
    p, lo, hi = t
    return f"{p * 100:5.1f}%  [{lo * 100:.1f}-{hi * 100:.1f}]"


def load_analysis(args, store=None, eng=None, cfg=None):
    cfg = cfg or Config.load(intel_path=args.intel)
    eng = eng or load_eng(args)
    store = store or Store(args.db)
    return Analysis(store, eng, cfg, runs=args.runs, seed=args.seed, rho=args.rho)


def load_eng(args):
    if not Path(args.engagement).exists():
        raise EngagementError(f"engagement file not found: {args.engagement} (see rfbench/examples/lab/engagement.yaml)")
    return Engagement.load(args.engagement)


# ---- commands ---------------------------------------------------------------------------------
def cmd_ingest(args):
    cfg = Config.load(intel_path=args.intel)
    eng = Engagement.open_scope() if args.no_engagement else load_eng(args)
    store = Store(args.db)
    inputs = [(k, f) for k in ("nmap", "nessus", "burp", "pcap", "nuclei", "trivy") for f in getattr(args, k) or []]
    if not inputs:
        print("nothing to ingest: pass --nmap / --nessus / --burp / --pcap / --nuclei / --trivy FILE", file=sys.stderr)
        return 2
    try:
        s = ingest(store, inputs, eng, cfg)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"ingested {len(inputs)} file(s): {s.hosts} hosts, {s.services} services, {s.raw_findings} raw findings "
          f"-> {s.findings} unique findings ({s.duplicates_merged} cross-tool duplicates merged, {s.untagged} without a rule)")
    if s.out_of_scope:
        print(f"SCOPE GUARD: dropped {s.out_of_scope} host(s) outside the authorized scope of '{eng.name}'")
    return 0


def _startup_inputs(args, prefix=""):
    return [(k, f) for k in ("nmap", "nessus", "burp", "nuclei", "trivy") for f in getattr(args, prefix + k, None) or []]


def cmd_weekly(args):
    cfg = Config.load(intel_path=args.intel)
    inputs = _startup_inputs(args)
    if not inputs:
        print("nothing to analyze: pass --trivy / --nuclei / --nmap / --nessus / --burp FILE", file=sys.stderr)
        return 2
    try:
        findings = startup_mod.load(inputs, cfg)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    items = startup_mod.build_fixes(findings, cfg)
    if args.markdown:
        print(startup_mod.markdown(items, args.top))
        return 0
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(startup_mod.html_page(items, args.top))
    print(f"{len(findings)} findings -> {len(items)} fixes; top {min(args.top, len(items))} written to {args.output}")
    return 0


def cmd_pr_comment(args):
    cfg = Config.load(intel_path=args.intel)
    try:
        base = startup_mod.load(_startup_inputs(args, "base_"), cfg) if _startup_inputs(args, "base_") else []
        head = startup_mod.load(_startup_inputs(args, "head_"), cfg) if _startup_inputs(args, "head_") else []
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not _startup_inputs(args, "head_"):
        print("error: pass at least one --head-trivy / --head-nuclei / --head-nmap file", file=sys.stderr)
        return 2
    c = startup_mod.compare(base, head, cfg)
    md = startup_mod.pr_markdown(c, cfg, args.fail_over)
    if args.output == "-":
        print(md)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(md + "\n")
    return 1 if args.fail_over is not None and c["risk_head"] - c["risk_base"] > args.fail_over else 0


def cmd_findings(args):
    store = Store(args.db)
    rows = [(f.id, f.ip, f.port or "-", f.tag, "" if f.cvss is None else f.cvss, f"{f.confidence:.2f}", ",".join(f.evidence_types), f.status)
            for f in store.findings()]
    table(rows, ["id", "host", "port", "tag", "cvss", "conf", "evidence", "status"])
    return 0


def cmd_paths(args):
    an = load_analysis(args)
    for s in an.sim.sims:
        for j in an.model.jewels:
            if args.target and j.host != args.target:
                continue
            paths = s.top_paths(j, top=args.top)
            ev = s.base
            print(f"\n[{s.persona.name}] {j.name} ({j.host}, >= {LEVEL_NAME[j.min_level]}): P = {pct(ev.p(j.name))}")
            if not paths:
                print("  no successful path in any run")
            for k, (chain, cond, uncond) in enumerate(paths, 1):
                print(f"  path {k}: {uncond * 100:.1f}% of runs ({cond * 100:.0f}% of successes)")
                for t in an.describe_chain(chain):
                    print(f"      - {t}")
    return 0


def cmd_simulate(args):
    an = load_analysis(args)
    c = an.sim.evaluate()
    rows = []
    for s in an.sim.sims:
        for j in an.model.jewels:
            rows.append((s.persona.name, f"{s.persona.weight:.2f}", j.name, pct(c.per_persona[s.persona.name].p(j.name))))
    table(rows, ["persona", "weight", "crown jewel", "P(reached) [95% CI]"])
    lo, hi = c.ci()
    print(f"\nexpected loss (weighted): {c.loss_mean:,.0f}  [95% CI {lo:,.0f} - {hi:,.0f}]   runs={an.runs} seed={an.seed} rho={an.rho}")
    return 0


def run_plans(an, steps_n, budget):
    base, steps = plan_fn(an.sim, an.fixes, max_steps=steps_n, budget=budget)
    cut, eff, note = min_effort_cut(an.model, an.fixes)
    return base, steps, cut, eff, note


def cmd_plan(args):
    an = load_analysis(args)
    base, steps, cut, eff, note = run_plans(an, args.steps, args.budget)
    print(f"Plan A - quick wins (greedy risk reduction per hour). Baseline expected loss {base:,.0f}")
    rows = [(k, s.fix.id, f"{s.fix.effort:.1f}h", f"-{s.gain:,.0f}", f"{s.loss_after:,.0f}", f"{s.cum_effort:.1f}h") for k, s in enumerate(steps, 1)]
    table(rows, ["#", "fix", "effort", "loss reduction", "loss after", "cumulative"])
    print("\nPlan B - complete cut (exact minimum effort; leaves no worst-case path to any crown jewel)")
    if cut:
        for f in cut:
            print(f"  - {f.id}  ({f.effort:.1f}h)  {f.name}")
        print(f"  total {eff:.1f}h   [{note}]")
    elif cut == ():
        print("  nothing to do: no crown jewel is reachable even in the worst case")
    else:
        print(f"  none found [{note}]")
    return 0


def cmd_fixes(args):
    an = load_analysis(args)
    table([(f.id, f.kind, f"{f.effort:.1f}h", f.max_cvss or "", f.name) for f in an.fixes], ["id", "kind", "effort", "max cvss", "name"])
    return 0


def cmd_whatif(args):
    an = load_analysis(args)
    try:
        before, after, sel = whatif_fn(an.sim, an.fixes, args.fix)
    except KeyError as e:
        print(f"error: {e.args[0]} (list ids with `rfbench fixes`)", file=sys.stderr)
        return 2
    print("applying: " + ", ".join(f.id for f in sel) + f"   (effort {sum(f.effort for f in sel):.1f}h)")
    rows = []
    for s in an.sim.sims:
        for j in an.model.jewels:
            rows.append((s.persona.name, j.name, pct(before.per_persona[s.persona.name].p(j.name)), pct(after.per_persona[s.persona.name].p(j.name))))
    table(rows, ["persona", "crown jewel", "before", "after"])
    print(f"\nexpected loss: {before.loss_mean:,.0f} -> {after.loss_mean:,.0f}  ({(1 - after.loss_mean / max(before.loss_mean, 1e-9)) * 100:.0f}% reduction)")
    return 0


def cmd_claim(args):
    store = Store(args.db)
    f = verify_mod.claim_fix(store, args.finding, args.note or "")
    print(f"{f.id} marked fix_claimed ({f.tag} on {f.ip}). Run `rfbench verify {f.id}` to prove it.")
    return 0


def cmd_verify(args):
    cfg = Config.load(intel_path=args.intel)
    eng = load_eng(args)
    store = Store(args.db)
    try:
        r = verify_mod.verify(store, eng, cfg, args.finding, result_xml=args.result, allow_intrusive=args.allow_intrusive)
    except (verify_mod.VerifyError, EngagementError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"{r['finding']}: {r['outcome']} -> status {r['status']}. {r['message']}")
    if "command" in r:
        print("   check: " + " ".join(r["command"]))
    return 0 if r["outcome"] in ("closed", "manual") else 1


def cmd_ledger(args):
    store = Store(args.db)
    ok, bad, n = ledger.verify(store)
    for e in ledger.entries(store)[-args.tail:]:
        print(f"#{e['seq']:<3} {e['ts']}  {e['kind']:<16} {e['hash'][:12]}")
    print(f"\nchain {'INTACT' if ok else 'BROKEN at entry ' + str(bad)} ({n} entries)")
    return 0 if ok else 1


def cmd_report(args):
    an = load_analysis(args)
    base, steps, cut, eff, _ = run_plans(an, 6, None)
    out = report_mod.build_html(an, steps, base, cut, eff, args.output)
    print(f"report written: {out}")
    return 0


def cmd_export(args):
    an = load_analysis(args)
    if args.what == "navigator":
        data = report_mod.navigator_layer(an)
    elif args.what == "defectdojo":
        data = exporters.defectdojo(an)
    elif args.what == "vex":
        data = exporters.cyclonedx_vex(an)
    else:
        base, steps, cut, eff, _ = run_plans(an, 6, None)
        data = report_mod.json_export(an, steps, base, cut, eff)
    txt = json.dumps(data, indent=2)
    if args.output:
        Path(args.output).write_text(txt, encoding="utf-8")
        print(f"written: {args.output}")
    else:
        print(txt)
    return 0


def cmd_calibrate(args):
    an = load_analysis(args)
    if args.template:
        bench_mod.calibration_template(an, args.template)
        print(f"template written: {args.template}. Fill the `success` column (1/0) from real lab trials, then run `rfbench calibrate FILE`.")
        return 0
    if not args.trials:
        print("pass a trials CSV or --template OUT", file=sys.stderr)
        return 2
    r = bench_mod.calibrate(an, args.trials)
    if r["n"] == 0:
        print("no completed trials (empty success column)")
        return 1
    print(f"trials: {r['n']}   Brier score: {r['brier']:.3f}   (always-predict-base-rate reference: {r['brier_climatology']:.3f})")
    table([(b["n"], f"{b['mean_pred']:.2f}", f"{b['observed']:.2f}") for b in r["bins"]], ["n", "mean predicted", "observed"])
    if r["small_sample"]:
        print("\nWARNING: fewer than 30 trials. Treat this as an anecdote, not a calibration.")
    return 0


def cmd_sensitivity(args):
    cfg = Config.load(intel_path=args.intel)
    eng = load_eng(args)
    rows, stable = bench_mod.sensitivity(Store(args.db), eng, cfg, runs=args.runs or 2000, seed=args.seed or 1337)
    table([(n, " > ".join(ids)) for n, ids in rows], ["assumption", "top fixes (in order)"])
    print("\nTop recommendation is " + ("STABLE across these assumptions." if stable else "NOT stable: it depends on the assumptions; treat the ranking with caution."))
    return 0


def cmd_scope_check(args):
    eng = load_eng(args)
    bad = [t for t in args.targets if not eng.target_in_scope(t)]
    for t in args.targets:
        print(f"{'OUT OF SCOPE' if t in bad else 'in scope':<13} {t}")
    return 1 if bad else 0


def cmd_snapshot(args):
    store = Store(args.db)
    if args.action == "list":
        rows = [(s["id"], s["ts"], s["label"]) for s in store.snapshots()]
        table(rows, ["id", "taken", "label"])
        return 0
    if args.action == "save":
        an = load_analysis(args, store=store)
        sid, p = snap_mod.take(store, an, args.label or "")
        print(f"snapshot {sid} saved: {len(p['findings'])} findings, expected loss {p['loss']:,.0f}")
        return 0
    snaps = store.snapshots()
    a_id = args.a if args.a is not None else (snaps[-2]["id"] if len(snaps) >= 2 else None)
    b_id = args.b if args.b is not None else (snaps[-1]["id"] if snaps else None)
    a, b = (store.get_snapshot(a_id) if a_id else None), (store.get_snapshot(b_id) if b_id else None)
    if not a or not b:
        print("need two snapshots to diff (redforge snapshot save)", file=sys.stderr)
        return 2
    d = snap_mod.diff(a, b)
    print(f"snapshot {a['id']} ({a['label'] or a['ts']}) -> {b['id']} ({b['label'] or b['ts']})")
    print(f"expected loss: {d['loss'][0]:,.0f} -> {d['loss'][1]:,.0f}")
    for key, title in (("new", "new findings"), ("gone", "findings no longer present"), ("closed", "verified closed"),
                       ("regressed", "REGRESSED"), ("reopened", "reopened")):
        if d[key]:
            print(f"{title}: {', '.join(d[key])}")
    for fid, x, y in d["confidence"]:
        print(f"confidence {fid}: {x:.2f} -> {y:.2f}")
    rows = [(per, j, "-" if o is None else pct((o, 0, 0))[:6], pct((n, 0, 0))[:6]) for (per, j), (o, n) in sorted(d["jewels"].items())]
    table(rows, ["persona", "crown jewel", "P before", "P after"])
    return 0


def cmd_clock(args):
    cfg = Config.load(intel_path=args.intel)
    eng = load_eng(args)
    store = Store(args.db)
    snap = store.get_snapshot(args.since)
    if snap is None:
        print("no snapshot to compare against; run `rfbench snapshot save` first", file=sys.stderr)
        return 2
    r = snap_mod.clock(store, eng, cfg, snap, runs=args.runs, seed=args.seed, rho=args.rho)
    print(f"Risk clock vs snapshot {snap['id']} ({snap['label'] or snap['ts']}): same findings, same seed, new threat intel")
    print(f"expected loss {r['loss_old']:,.0f} -> {r['loss_new']:,.0f}   (SE {r['se'][0]:,.0f} / {r['se'][1]:,.0f}; same samples, so the change is due to the intel)")
    if not r["cve_changes"]:
        print("no relevant intel changes for the CVEs in your findings")
    for c in r["cve_changes"]:
        print(f"  {c['cve']}: {'; '.join(c['notes'])}   hosts: {', '.join(c['hosts'])}")
    if r["missing_in_new"]:
        print(f"\nWARNING: {len(r['missing_in_new'])} CVE(s) had intel in the snapshot but have NO row in the new intel ({', '.join(r['missing_in_new'][:5])}"
              f"{', ...' if len(r['missing_in_new']) > 5 else ''}). They are treated as having no threat signal, which lowers risk. "
              "Usually this means an incomplete feed: build it with `rfbench intel import --base <previous intel.csv> ...`.")
    elif r["msf_dropped"]:
        print("\nNOTE: some CVEs lost their Metasploit flag. EPSS and KEV feeds do not carry Metasploit data; pass --msf <cve list> or --base <previous intel.csv> to keep it.")
    if r["step_moves"]:
        print("\nattack steps whose success probability moved the most:")
        table([(m["persona"], m["step"], f"{m['p_old']:.2f}", f"{m['p_new']:.2f}") for m in r["step_moves"]], ["persona", "step", "p old", "p new"])
    return 0


def cmd_intel(args):
    table_ = {}
    if args.base:
        table_ = dict(intel_mod.load(args.base).table)
    n = 0
    if args.epss:
        n += intel_mod.import_epss(args.epss, table_)
    if args.kev:
        n += intel_mod.import_kev(args.kev, table_)
    if args.msf:
        n += intel_mod.import_msf(args.msf, table_)
    intel_mod.write(args.output, table_)
    print(f"{len(table_)} CVEs written to {args.output} ({n} rows imported)")
    return 0


def cmd_msf_plan(args):
    cfg = Config.load(intel_path=args.intel)
    eng = load_eng(args)
    store = Store(args.db)
    text, included, skipped = msf_mod.build_resource_script(store, eng, cfg)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"check-only resource script written: {args.output} ({len(included)} check(s), {len(skipped)} skipped)")
    else:
        print(text)
    for fid, why in skipped:
        print(f"skipped {fid}: {why}", file=sys.stderr)
    return 0


def cmd_msf_import(args):
    cfg = Config.load(intel_path=args.intel)
    eng = load_eng(args)
    store = Store(args.db)
    r = msf_mod.import_check_output(store, eng, cfg, args.log, tag=args.tag)
    print(f"positive: {r['positive']} (new findings: {r['created']})  negative: {r['negative']} (closed after claimed fix: {r['closed']})  "
          f"unmatched: {r['unmatched']}  out of scope: {r['out_of_scope']}")
    return 0


def cmd_next_checks(args):
    an = load_analysis(args)
    base, rows = next_checks(an, top=args.top)
    print(f"Baseline expected loss {base:,.0f}. Findings whose validation would move that estimate the most, per hour of checking:\n")
    table([(r.finding_id, f"{r.host}:{r.port or '-'}", r.tag, f"{r.confidence:.2f}", f"{r.shift:,.0f}", r.method, f"{r.cost_h:g}h") for r in rows],
          ["finding", "where", "tag", "conf", "expected shift", "how to check", "cost"])
    return 0


def cmd_serve(args):
    from .server import make_server
    an = load_analysis(args)
    try:
        srv = make_server(an, host=args.host, port=args.port, allow_remote=args.allow_remote)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"serving read-only report and API on http://{args.host}:{srv.server_address[1]}/  (no authentication; Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_demo(args):
    cfg = Config.load(intel_path=args.intel)
    eng = Engagement.load(EXAMPLE_DIR / "engagement.yaml")
    store = Store(args.db if args.db != "redforge.db" else ":memory:")
    print("== 1. Ingest: Nmap XML + Nessus export + Burp XML + packet capture (synthetic demo lab) ==")
    s = ingest(store, [("nmap", EXAMPLE_DIR / "nmap.xml"), ("nessus", EXAMPLE_DIR / "nessus.nessus"),
                       ("burp", EXAMPLE_DIR / "burp.xml"), ("pcap", EXAMPLE_DIR / "capture.pcap")], eng, cfg)
    print(f"{s.hosts} hosts, {s.raw_findings} raw findings -> {s.findings} unique ({s.duplicates_merged} merged across tools)\n")
    an = Analysis(store, eng, cfg, runs=args.runs, seed=args.seed, rho=args.rho)
    print("== 2. Simulate attackers (seeded Monte Carlo, 3 personas) ==")
    c = an.sim.evaluate()
    rows = [(s.persona.name, j.name, pct(c.per_persona[s.persona.name].p(j.name))) for s in an.sim.sims for j in an.model.jewels]
    table(rows, ["persona", "crown jewel", "P(reached) [95% CI]"])
    lo, hi = c.ci()
    print(f"expected loss {c.loss_mean:,.0f} [{lo:,.0f} - {hi:,.0f}]\n")
    print("== 3. Most likely path to the customer database (targeted attacker) ==")
    sim_t = next(s for s in an.sim.sims if s.persona.name == "targeted")
    jew = next(j for j in an.model.jewels if j.name == "Customer database")
    for chain, cond, uncond in sim_t.top_paths(jew, top=1):
        print(f"{uncond * 100:.1f}% of runs:")
        for t in an.describe_chain(chain):
            print(f"  - {t}")
    print("\n== 4. Which check is worth running next? (value of information) ==")
    _, checks = next_checks(an, top=3)
    table([(r.finding_id, f"{r.host}:{r.port or '-'}", r.tag, f"{r.confidence:.2f}", r.method) for r in checks], ["finding", "where", "tag", "conf", "how to check"])
    print("\n== 5. Import Metasploit CHECK results (sample log) and see confidence rise ==")
    r = msf_mod.import_check_output(store, eng, cfg, EXAMPLE_DIR / "msf_check_output.txt")
    print(f"positive checks imported: {r['positive']}")
    an = Analysis(store, eng, cfg, runs=args.runs, seed=args.seed, rho=args.rho)
    c1 = an.sim.evaluate()
    print(f"expected loss {c.loss_mean:,.0f} -> {c1.loss_mean:,.0f} after confirming findings\n")
    print("== 6. Fix plans ==")
    base, steps, cut, eff, note = run_plans(an, 4, None)
    table([(k, s.fix.id, f"{s.fix.effort:.1f}h", f"{s.loss_after:,.0f}") for k, s in enumerate(steps, 1)], ["#", "quick win", "effort", "loss after"])
    print(f"complete cut ({eff:.1f}h): " + ", ".join(f.id for f in cut) if cut else f"complete cut: {note}")
    print("\n== 7. Prove a fix: claim it, recheck offline, see risk drop ==")
    target = next(f for f in store.findings() if f.tag == "db_blank_password")
    verify_mod.claim_fix(store, target.id, "set a strong root password")
    r = verify_mod.verify(store, eng, cfg, target.id, result_xml=str(EXAMPLE_DIR / "recheck_db01_fixed.xml"))
    print(f"{target.id} ({target.ip}:3306 blank DB password): {r['outcome']} -> {r['status']}")
    an2 = Analysis(store, eng, cfg, runs=args.runs, seed=args.seed, rho=args.rho)
    c2 = an2.sim.evaluate()
    print(f"expected loss after the verified fix: {c1.loss_mean:,.0f} -> {c2.loss_mean:,.0f}")
    ok, bad, n = ledger.verify(store)
    print(f"evidence ledger: {'intact' if ok else 'BROKEN'} ({n} entries)")
    base2, steps2, cut2, eff2, _ = run_plans(an2, 6, None)
    report_mod.build_html(an2, steps2, base2, cut2, eff2, args.output)
    print(f"\nHTML report: {args.output}")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog="rfbench", description="Attack-path prioritization for scanner data. Use only on systems you are authorized to test.")
    ap.add_argument("--version", action="version", version=f"rfbench {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        p = sub.add_parser(name, help=help_)
        common(p)
        p.set_defaults(fn=fn)
        return p

    p = add("demo", cmd_demo, "run the full workflow on the bundled synthetic lab")
    p.add_argument("-o", "--output", default="redforge-demo-report.html")
    p = add("ingest", cmd_ingest, "load Nmap XML / Nessus exports (scope-checked)")
    p.add_argument("--nmap", action="append", help="Nmap XML (-oX)")
    p.add_argument("--nessus", action="append", help="Nessus .nessus export")
    p.add_argument("--burp", action="append", help="Burp Suite XML issue export")
    p.add_argument("--pcap", action="append", help="packet capture (pcap or pcapng)")
    p.add_argument("--nuclei", action="append", help="Nuclei JSON-lines output (nuclei -jsonl)")
    p.add_argument("--trivy", action="append", help="Trivy JSON report (--format json)")
    p.add_argument("--no-engagement", action="store_true", help="no engagement file: treat everything in the files as in scope (use only for your own systems)")
    p = add("weekly", cmd_weekly, "plain-English 'fix these things this week' page with a ready-to-paste ticket for each fix (startup mode)")
    p.add_argument("--nuclei", action="append")
    p.add_argument("--trivy", action="append")
    p.add_argument("--nmap", action="append")
    p.add_argument("--nessus", action="append")
    p.add_argument("--burp", action="append")
    p.add_argument("--top", type=int, default=3)
    p.add_argument("-o", "--output", default="weekly.html", help="HTML output (default weekly.html); use --markdown for text instead")
    p.add_argument("--markdown", action="store_true", help="print Markdown to stdout instead of writing HTML")
    p = add("pr-comment", cmd_pr_comment, "compare scanner output from a pull request's base and head and write a Markdown risk-change comment")
    for k in ("nuclei", "trivy", "nmap"):
        p.add_argument(f"--base-{k}", action="append", default=[])
        p.add_argument(f"--head-{k}", action="append", default=[])
    p.add_argument("-o", "--output", default="-", help="Markdown file (default stdout)")
    p.add_argument("--fail-over", type=float, help="exit 1 if the risk score rises by more than this")
    add("findings", cmd_findings, "list deduplicated findings with confidence")
    p = add("paths", cmd_paths, "most likely attack paths per persona")
    p.add_argument("--target")
    p.add_argument("--top", type=int, default=2)
    add("simulate", cmd_simulate, "probability of reaching each crown jewel")
    p = add("plan", cmd_plan, "quick-win plan and exact complete-cut plan")
    p.add_argument("--steps", type=int, default=8)
    p.add_argument("--budget", type=float, help="max effort hours for the quick-win plan")
    p = add("next-checks", cmd_next_checks, "which validation check would shrink uncertainty about your risk the most")
    p.add_argument("--top", type=int, default=10)
    p = add("msf-plan", cmd_msf_plan, "write a CHECK-ONLY Metasploit resource script for in-scope findings")
    p.add_argument("-o", "--output")
    p = add("msf-import", cmd_msf_import, "import msfconsole check results as evidence")
    p.add_argument("log")
    p.add_argument("--tag", help="finding tag the log lines refer to (otherwise taken from the preceding `use` line or the message)")
    p = add("serve", cmd_serve, "serve the report and a read-only JSON API on localhost")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--allow-remote", action="store_true", help="allow a non-loopback bind (the API has no authentication)")
    add("fixes", cmd_fixes, "list candidate fixes")
    p = add("whatif", cmd_whatif, "simulate applying fixes before doing them")
    p.add_argument("--fix", action="append", required=True)
    p = add("claim-fix", cmd_claim, "mark a finding as fixed (unverified)")
    p.add_argument("finding")
    p.add_argument("--note")
    p = add("verify", cmd_verify, "targeted recheck of one finding (scope-guarded)")
    p.add_argument("finding")
    p.add_argument("--result", help="exported nmap XML to verify offline instead of scanning")
    p.add_argument("--allow-intrusive", action="store_true", help="permit a live recheck with an intrusive NSE script (exploit/login attempt)")
    p = add("ledger", cmd_ledger, "show and verify the hash-chained evidence ledger")
    p.add_argument("--tail", type=int, default=15)
    p = add("report", cmd_report, "write the HTML report")
    p.add_argument("-o", "--output", default="redforge-report.html")
    p = add("export", cmd_export, "export ATT&CK Navigator layer or JSON")
    p.add_argument("what", choices=["navigator", "json", "defectdojo", "vex"])
    p.add_argument("-o", "--output")
    p = add("calibrate", cmd_calibrate, "compare predicted edge probabilities with real lab trial outcomes")
    p.add_argument("trials", nargs="?")
    p.add_argument("--template")
    add("sensitivity", cmd_sensitivity, "does the top recommendation survive changed assumptions?")
    p = add("scope-check", cmd_scope_check, "exit 0 only if every IP/CIDR is fully inside the authorized scope (use before scanning)")
    p.add_argument("targets", nargs="+")
    p = add("snapshot", cmd_snapshot, "save or compare point-in-time risk snapshots (retest diff)")
    p.add_argument("action", choices=["save", "list", "diff"])
    p.add_argument("--label")
    p.add_argument("--a", type=int, help="older snapshot id (diff)")
    p.add_argument("--b", type=int, help="newer snapshot id (diff)")
    p = add("clock", cmd_clock, "re-score current findings under new --intel versus a snapshot's intel (no rescan)")
    p.add_argument("--since", default="latest", help="snapshot id (default: latest)")
    p = sub.add_parser("intel", help="build an intel CSV from EPSS / CISA KEV / Metasploit CVE lists")
    p.set_defaults(fn=cmd_intel)
    p.add_argument("action", choices=["import"])
    p.add_argument("--epss")
    p.add_argument("--kev")
    p.add_argument("--msf")
    p.add_argument("--base", help="existing intel CSV to extend")
    p.add_argument("-o", "--output", required=True)
    return ap


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) must not crash on unusual characters in scan data
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    before = db_mod.open_connections()
    try:
        return args.fn(args)
    except EngagementError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:  # e.g. `rfbench export json | head`
        return 0
    finally:  # release SQLite files this command opened (Windows refuses to delete or move an open file); stores opened by the caller stay open
        db_mod.close_opened_since(before)


if __name__ == "__main__":
    sys.exit(main())

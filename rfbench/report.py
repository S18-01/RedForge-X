"""Self-contained HTML report (inline SVG, no external assets), ATT&CK Navigator layer, JSON export."""
from __future__ import annotations

import html
import json
from datetime import date

from . import fixes as fx
from . import ledger
from .models import LEVEL_NAME

E = html.escape


def zone_order(eng, zones_present):
    order = ["internet"] if "internet" in eng.zones or any(f.src == "internet" for f in eng.flows) else []
    frontier = list(order)
    while frontier:
        z = frontier.pop(0)
        for f in eng.flows:
            if f.src == z and f.dst not in order:
                order.append(f.dst)
                frontier.append(f.dst)
    for z in list(eng.zones) + sorted(zones_present):
        if z not in order:
            order.append(z)
    return order


def heat(p):
    # white -> amber -> red
    r = 255
    g = int(255 - 175 * min(1.0, p * 1.4))
    b = int(255 - 235 * min(1.0, p * 1.4))
    return f"rgb({r},{g},{b})"


def attack_map_svg(an, host_p, paths):
    m, eng = an.model, an.eng
    zones_present = {m.zone[ip] for ip in m.zone}
    order = zone_order(eng, zones_present)
    colw, hostw, hosth, top = 210, 160, 38, 56
    pos, zpos = {}, {}
    maxrows = 1
    for ci, z in enumerate(order):
        hosts = sorted(ip for ip, zz in m.zone.items() if zz == z)
        maxrows = max(maxrows, len(hosts))
        x = 20 + ci * colw
        zpos[z] = (x, len(hosts))
        for ri, ip in enumerate(hosts):
            pos[ip] = (x + 15, top + 18 + ri * 52)
    width = 40 + len(order) * colw
    height = top + 40 + maxrows * 52
    jewel_hosts = {j.host for j in m.jewels}
    o = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Attack map" class="map" xmlns="http://www.w3.org/2000/svg">',
         '<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
         '<path d="M0 0L10 5L0 10z" fill="var(--edge)"/></marker><marker id="pr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
         '<path d="M0 0L10 5L0 10z" fill="var(--path)"/></marker></defs>']
    for z, (x, nh) in zpos.items():
        h = max(1, nh) * 52 + 28
        o.append(f'<rect x="{x}" y="{top - 4}" width="{colw - 30}" height="{h}" rx="8" class="zone"/>')
        o.append(f'<text x="{x + 10}" y="{top + 12}" class="zl">{E(z)}</text>')
    for f in eng.flows:
        if f.src in zpos and f.dst in zpos:
            x1 = zpos[f.src][0] + colw - 30
            x2 = zpos[f.dst][0]
            if x2 > x1:
                y = top + 6
                lab = "any" if f.ports is None else ",".join(str(p) for p in sorted(f.ports))
                o.append(f'<line x1="{x1}" y1="{y}" x2="{x2 - 2}" y2="{y}" class="flow" marker-end="url(#ar)"/>')
                o.append(f'<text x="{(x1 + x2) / 2}" y="{y - 5}" class="fl" text-anchor="middle">{E(f.id)} {E(lab)}</text>')
    drawn = set()
    for persona, chain in paths:
        prev = None
        for idx in chain:
            i = m.instances[idx]
            src = i.src or prev
            if i.type == "local" or src is None or src not in pos or i.target not in pos or (src, i.target) in drawn:
                prev = i.target
                continue
            drawn.add((src, i.target))
            x1, y1 = pos[src]
            x2, y2 = pos[i.target]
            o.append(f'<line x1="{x1 + hostw if x2 > x1 else x1}" y1="{y1 + hosth / 2}" x2="{x2 if x2 > x1 else x2 + hostw}" y2="{y2 + hosth / 2}" class="path" marker-end="url(#pr)"/>')
            prev = i.target
    for ip, (x, y) in pos.items():
        p = host_p.get(ip, 0.0)
        cls = "node jewel" if ip in jewel_hosts else "node"
        o.append(f'<g><title>{E(an.name(ip))}: {p * 100:.0f}% of weighted runs end with access</title>'
                 f'<rect x="{x}" y="{y}" width="{hostw}" height="{hosth}" rx="6" class="{cls}" style="fill:{heat(p)}"/>'
                 f'<text x="{x + 8}" y="{y + 15}" class="hn">{E((an.names.get(ip) or ip).split(".")[0])}{" ★" if ip in jewel_hosts else ""}</text>'
                 f'<text x="{x + 8}" y="{y + 29}" class="hp">{E(ip)} · {p * 100:.0f}%</text></g>')
    o.append("</svg>")
    return "".join(o)


CSS = """
:root{--bg:#fff;--fg:#1c2330;--mut:#5b6678;--card:#f5f7fa;--line:#d9dee7;--edge:#7b8696;--path:#c0262d;--acc:#1f5fbf}
@media (prefers-color-scheme:dark){:root{--bg:#10151d;--fg:#e6eaf0;--mut:#9aa6b8;--card:#18202b;--line:#2b3646;--edge:#8793a6;--path:#ff6b6b;--acc:#6aa5ff}}
*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;max-width:1100px;margin:auto}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:30px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}
.mut{color:var(--mut)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:14px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card b{font-size:22px;display:block}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:8px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}.wrap{overflow-x:auto}code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
.map{width:100%;height:auto;border:1px solid var(--line);border-radius:10px;background:var(--card)}.zone{fill:none;stroke:var(--line);stroke-dasharray:4 3}
.zl{fill:var(--mut);font:600 12px system-ui}.flow{stroke:var(--edge);stroke-width:1.5}.fl{fill:var(--mut);font:11px system-ui}.path{stroke:var(--path);stroke-width:2.2}
.node{stroke:var(--edge)}.node.jewel{stroke:var(--path);stroke-width:2}.hn{fill:#1c2330;font:600 12px system-ui}.hp{fill:#394456;font:11px system-ui}
.ok{color:#1a7f4b}.bad{color:var(--path);font-weight:600}ol{margin:4px 0 8px 18px;padding:0}.pill{display:inline-block;padding:1px 8px;border:1px solid var(--line);border-radius:99px;font-size:12px;margin-right:4px}
"""


def build_html(an, steps, base_loss, cut, cut_eff, out_path, title=None):
    sim, m = an.sim, an.model
    combined = sim.evaluate()
    host_p = sim.host_probs()
    lo, hi = combined.ci()
    ok, bad, n_led = ledger.verify(an.store)
    paths, path_blocks = [], []
    for s in sim.sims:
        for j in m.jewels:
            tp = s.top_paths(j, top=1)
            if tp:
                chain, cond, uncond = tp[0]
                paths.append((s.persona.name, chain))
                steps_txt = "".join(f"<li>{E(t)}</li>" for t in an.describe_chain(chain))
                path_blocks.append(f"<tr><td>{E(s.persona.name)}</td><td>{E(j.name)}</td><td>{uncond * 100:.0f}% of all runs<br><span class='mut'>({cond * 100:.0f}% of successful runs)</span></td><td><ol>{steps_txt}</ol></td></tr>")
    j_rows = []
    for s in sim.sims:
        ev = combined.per_persona[s.persona.name]
        for j in m.jewels:
            p, a, b = ev.p(j.name)
            j_rows.append(f"<tr><td>{E(s.persona.name)} <span class='mut'>(w={s.persona.weight:.2f}, from {E(s.persona.vantage)})</span></td><td>{E(j.name)}</td><td>{p * 100:.1f}% <span class='mut'>[{a * 100:.1f}–{b * 100:.1f}]</span></td></tr>")
    plan_rows = "".join(
        f"<tr><td>{k}</td><td><code>{E(s.fix.id)}</code><br>{E(s.fix.name)}</td><td>{s.fix.effort:.1f} h</td><td>−{s.gain:,.0f}</td><td>{s.loss_after:,.0f}</td></tr>"
        for k, s in enumerate(steps, 1))
    if cut:
        cut_html = "<ol>" + "".join(f"<li><code>{E(f.id)}</code> {E(f.name)} <span class='mut'>({f.effort:.1f} h)</span></li>" for f in cut) + f"</ol><p>Total {cut_eff:.1f} h. After these, no crown jewel is reachable even if every modelled step succeeds.</p>"
    elif cut == ():
        cut_html = "<p>No crown jewel is reachable even in the worst case.</p>"
    else:
        cut_html = "<p class='mut'>No complete cut found within the search limit.</p>"
    f_rows = "".join(
        f"<tr><td><code>{E(f.id)}</code></td><td>{E(an.name(f.ip))}</td><td>{f.port if f.port is not None else '—'}</td><td>{E(f.tag)}</td>"
        f"<td>{E(f.title)}</td><td>{'' if f.cvss is None else f.cvss}</td><td>{f.confidence:.2f}<br><span class='mut'>{E(', '.join(f.evidence_types))}</span></td><td>{E(f.status)}</td></tr>"
        for f in sorted(an.findings, key=lambda f: (f.tag == "untagged", -(f.cvss or 0), f.id)))
    untagged = sum(1 for f in an.findings if f.tag == "untagged")
    owasp = {}
    for f in an.findings:
        cat = an.cfg.classifier.owasp(f.tag)
        if cat:
            owasp.setdefault(cat, []).append(f)
    owasp_rows = "".join(
        f"<tr><td>{E(cat)}</td><td>{len(fs)}</td><td>{E(', '.join(sorted({an.name(f.ip) for f in fs})))}</td><td>{E(', '.join(sorted({f.tag for f in fs})))}</td></tr>"
        for cat, fs in sorted(owasp.items()))
    sources = {}
    for f in an.findings:
        for e in f.evidence:
            sources[e["source"]] = sources.get(e["source"], 0) + 1
    src_pills = "".join(f"<span class='pill'>{E(k)}: {v}</span>" for k, v in sorted(sources.items()))
    led = (f'<span class="ok">intact ({n_led} entries)</span>' if ok else f'<span class="bad">BROKEN at entry {bad}</span>')
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(title or 'RedForge X report')}</title><style>{CSS}</style></head><body>
<h1>RedForge X — attack-path report</h1>
<div class="mut">Engagement <b>{E(an.eng.name)}</b> · {date.today().isoformat()} · {an.runs:,} seeded runs per persona (seed {an.seed}, correlation {an.rho}) · evidence ledger {led}</div>
<div class="cards">
<div class="card"><span class="mut">Expected loss (weighted)</span><b>{combined.loss_mean:,.0f}</b><span class="mut">95% CI {lo:,.0f} – {hi:,.0f}</span></div>
<div class="card"><span class="mut">Findings</span><b>{len(an.findings)}</b><span class="mut">{untagged} not modelled (no rule)</span></div>
<div class="card"><span class="mut">Attack steps modelled</span><b>{len(m.instances)}</b><span class="mut">{len(m.jewels)} crown jewel(s)</span></div>
<div class="card"><span class="mut">Quick-win plan</span><b>{(base_loss - (steps[-1].loss_after if steps else base_loss)) / max(base_loss, 1e-9) * 100:.0f}%</b><span class="mut">risk reduction in {steps[-1].cum_effort if steps else 0:.1f} h</span></div></div>
<h2>Attack map</h2><div class="wrap">{attack_map_svg(an, host_p, paths)}</div>
<p class="mut">Host colour = share of weighted simulated runs ending with access. ★ = crown jewel. Red arrows = most frequent successful path per persona and jewel (drawn host to host; the source of a remote step is the previous host on that path).</p>
<h2>Probability of reaching each crown jewel</h2><div class="wrap"><table><tr><th>Persona</th><th>Crown jewel</th><th>P(reached) [95% Wilson CI]</th></tr>{''.join(j_rows)}</table></div>
<h2>Most likely attack paths</h2><div class="wrap"><table><tr><th>Persona</th><th>Target</th><th>Frequency</th><th>Steps</th></tr>{''.join(path_blocks)}</table></div>
<h2>Fix plan A — quick wins (greedy, risk reduction per hour)</h2>
<div class="wrap"><table><tr><th>#</th><th>Fix</th><th>Effort</th><th>Expected-loss reduction</th><th>Loss after</th></tr>{plan_rows}</table></div>
<p class="mut">Greedy selection is a heuristic and is myopic when several parallel paths must all be closed; plan B below checks for that.</p>
<h2>Fix plan B — complete cut (exact, minimum effort)</h2>{cut_html}
<h2>OWASP Top 10:2021 view</h2><div class="wrap"><table><tr><th>Category</th><th>Findings</th><th>Hosts</th><th>Tags</th></tr>{owasp_rows or '<tr><td colspan=4 class="mut">No findings map to an OWASP category.</td></tr>'}</table></div>
<p class="mut">Mapping is editable in <code>classify.yaml</code> (<code>owasp:</code>); it covers web-facing tags only.</p>
<h2>Findings</h2><p>Evidence sources: {src_pills}</p><div class="wrap"><table><tr><th>ID</th><th>Host</th><th>Port</th><th>Tag</th><th>Title</th><th>CVSS</th><th>Confidence / evidence</th><th>Status</th></tr>{f_rows}</table></div>
<h2>Assumptions and limits</h2><ul>
<li>Edge probabilities are heuristics derived from rule base rates, EPSS/KEV/Metasploit signals and persona skill. They are <b>not</b> measured unless you ran <code>redforge calibrate</code> with lab trials.</li>
<li>Only findings that match a rule are modelled; the rest are listed but do not create attack edges.</li>
<li>Same-zone traffic is assumed open; inter-zone traffic follows the flows in the engagement file.</li>
<li>Results describe your scan data and your engagement file. They are decision support, not a substitute for a penetration test.</li></ul>
</body></html>"""
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return out_path


def navigator_layer(an):
    best = {}
    for i in an.model.instances:
        tid = i.attack.get("id")
        if not tid:
            continue
        p = max(an.model.instance_p(i, per) for per in an.model.personas)
        cur = best.get(tid)
        if cur is None or p > cur["p"]:
            best[tid] = {"p": p, "name": i.attack.get("name", ""), "rule": i.rule_id}
    return {
        "name": f"RedForge X: {an.eng.name}", "versions": {"attack": "15", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack", "description": "Techniques with modelled attack steps; score = highest step success probability (percent).",
        "gradient": {"colors": ["#ffe9b3", "#c0262d"], "minValue": 0, "maxValue": 100},
        "techniques": [{"techniqueID": t, "score": round(v["p"] * 100), "comment": f"{v['name']} (rule {v['rule']})"} for t, v in sorted(best.items())],
    }


def json_export(an, steps, base_loss, cut, cut_eff):
    c = an.sim.evaluate()
    return {
        "engagement": an.eng.name, "runs": an.runs, "seed": an.seed, "correlation": an.rho,
        "expected_loss": {"mean": c.loss_mean, "ci95": list(c.ci())},
        "jewels": {s.persona.name: {j.name: dict(zip(("p", "lo", "hi"), c.per_persona[s.persona.name].p(j.name))) for j in an.model.jewels} for s in an.sim.sims},
        "quick_wins": [{"fix": s.fix.id, "effort_h": s.fix.effort, "gain": s.gain, "loss_after": s.loss_after} for s in steps],
        "complete_cut": None if cut is None else {"fixes": [f.id for f in cut], "effort_h": cut_eff},
        "findings": [{"id": f.id, "host": f.ip, "port": f.port, "tag": f.tag, "title": f.title, "cves": f.cves, "cvss": f.cvss,
                      "confidence": round(f.confidence, 4), "evidence": f.evidence_types, "status": f.status,
                      "owasp": an.cfg.classifier.owasp(f.tag)} for f in an.findings],
        "ledger_ok": ledger.verify(an.store)[0],
    }

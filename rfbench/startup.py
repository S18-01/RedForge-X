"""Startup mode: rank findings without a network model, group them into fixes, write plain-English tickets.

Deliberately simple and transparent. risk = cvss/10 * exploit-maturity * confidence * exposure.
Nothing here knows your network, so it cannot see attack paths; it says so on every page it writes.
"""
from __future__ import annotations

import html
import re
from urllib.parse import urlparse
from dataclasses import dataclass, field

from .db import Store
from .engagement import Engagement
from .ingest import ingest

NUCLEI_RE = re.compile(r"nuclei \S+ (\S+) at (\S+)")
NOTE = ("Ranked on the findings alone (CVSS, known-exploitation data, confidence, exposure). RedForge does not know your network "
        "in this mode, so it cannot tell you which finding connects to your sensitive systems. Effort numbers are rough estimates.")


def load(inputs, cfg):
    """Ingest scanner files into a throw-away in-memory store with open scope; return open findings."""
    store = Store(":memory:")
    ingest(store, inputs, Engagement.open_scope(), cfg)
    out = [f for f in store.findings() if f.status != "verified_closed"]
    store.conn.close()
    return out


def exposure(f, cfg):
    ex = cfg.settings["startup"]["exposure"]
    return max(ex.get(e["source"], ex["default"]) for e in f.evidence) if f.evidence else ex["default"]


def risk(f, cfg):
    m, public, why = cfg.intel.maturity(f.cves, cfg.settings)
    return (f.cvss or 5.0) / 10.0 * m * f.confidence * exposure(f, cfg), m, public


def _vkey(v):
    return [int(p) if p.isdigit() else p for p in re.split(r"[.\-+~:_]", v) if p]


def _max_version(vs):
    try:
        return max(vs, key=_vkey)
    except TypeError:  # mixed int/str segments
        return sorted(vs)[-1]


@dataclass
class FixItem:
    id: str
    title: str
    kind: str
    where: list
    findings: list
    score: float
    effort: float
    why: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    verify: str = ""
    cves: list = field(default_factory=list)

    @property
    def per_hour(self):
        return self.score / max(self.effort, 0.1)


def _why(group, cfg):
    out = []
    cves = sorted({c for f in group for c in f.cves})
    kev = [c for c in cves if (cfg.intel.get(c) or {}).get("kev")]
    msf = [c for c in cves if (cfg.intel.get(c) or {}).get("msf")]
    ep = max([(cfg.intel.get(c) or {}).get("epss", 0.0) for c in cves] or [0.0])
    if kev:
        out.append(f"Attackers are using this in the real world right now (CISA Known Exploited Vulnerabilities list: {', '.join(kev)}).")
    if msf:
        out.append("A ready-made exploit module is publicly available, so little skill is needed.")
    if ep >= 0.1:
        out.append(f"Exploit-likelihood score (EPSS) is {ep * 100:.0f}% for the next 30 days.")
    if any(any(e["source"] != "trivy" for e in f.evidence) for f in group):
        out.append("A scanner confirmed it by actively checking the running service.")
    elif group:
        out.append("It is installed in your image or code. Whether the internet can reach it depends on how the service is exposed.")
    if not out:
        out.append("It is rated serious by the scanner, but we have no extra sign that it is being exploited.")
    return out


def build_fixes(findings, cfg, catalog=None):
    catalog = catalog if catalog is not None else cfg.fixes
    eff_cfg = cfg.settings["startup"]["default_effort_hours"]
    groups = {}
    for f in findings:
        src = f.evidence[0]["source"] if f.evidence else ""
        if src == "trivy" and f.product:
            groups.setdefault(("pkg", f.ip, f.product), []).append(f)
        else:
            groups.setdefault(("tag", f.tag, f.title if f.tag == "untagged" else ""), []).append(f)
    items = []
    for key, g in groups.items():
        score = sum(risk(f, cfg)[0] for f in g)
        hosts = sorted({f"{f.ip}:{f.port}" if f.port else f.ip for f in g})
        cves = sorted({c for f in g for c in f.cves})
        if key[0] == "pkg":
            art = key[1].replace("artifact:", "", 1)
            fixed = []
            for f in g:
                m = re.search(r"fixed in ([^\s;]+)", f.evidence[0]["detail"].split(";", 1)[-1])
                if m:
                    fixed.append(m.group(1))
            inst = ", ".join(sorted({f.version for f in g}))
            if fixed and len(fixed) == len(g):
                tgt = _max_version(fixed)
                title = f"Upgrade {key[2]} to {tgt} or newer in {art}"
                steps = [f"Update {key[2]} (now {inst}) to {tgt} or newer. Rebuild the image or reinstall dependencies.",
                         "Redeploy, then re-run the scanner (below) to confirm the finding is gone."]
            elif fixed:
                title = f"Upgrade {key[2]} in {art} (some issues have no fix yet)"
                steps = [f"Update {key[2]} (now {inst}) to at least {_max_version(fixed)}; that clears the issues with a released fix.",
                         "For the rest, no fixed version exists yet: remove the package if unused, or note the risk and recheck next week."]
            else:
                title = f"No fix released yet for {key[2]} in {art}: decide to remove or accept"
                steps = [f"Check whether {key[2]} is really needed in the image; remove it if not (smaller image, fewer findings).",
                         "If it is needed, record the accepted risk and re-scan next week for a fixed release."]
            m = f"trivy image --format json {art}"
            items.append(FixItem(f"pkg:{art}:{key[2]}", title, "package upgrade", [art], g, score, eff_cfg["package_upgrade"],
                                 _why(g, cfg), steps, f"Run `{m}` (or `trivy fs .` for a repo) and confirm {key[2]} no longer appears.", cves))
        else:
            tag = key[1]
            cat = (catalog.get("tags") or {}).get(tag)
            title0 = g[0].title
            name = cat["name"] if cat else title0
            effort = (cat["setup"] + cat["per_host"] * len(hosts)) if cat else eff_cfg["config_or_code"] * len(hosts) ** 0.5
            tpl = []
            for f in g:
                for e in f.evidence:
                    m = NUCLEI_RE.search(e["detail"])
                    if m:
                        u = urlparse(m.group(2) if "://" in m.group(2) else "//" + m.group(2))
                        tpl.append((m.group(1), f"{u.scheme}://{u.netloc}" if u.scheme else u.netloc))
            if tpl:
                vf = f"Re-run: `nuclei -u {tpl[0][1]} -id {tpl[0][0]}` and confirm it no longer matches."
            else:
                vf = "Re-run the scanner that found it and confirm the finding is gone."
            steps = [f"{name}.", f"Affected: {', '.join(hosts[:10])}" + (f" and {len(hosts) - 10} more" if len(hosts) > 10 else "") + "."]
            if tag == "untagged":
                steps = [f"Open the finding details for '{title0}' and apply the vendor or template guidance (RedForge has no built-in fix recipe for this one).", steps[1]]
            items.append(FixItem(f"{tag}:{title0}"[:80], name + (f" ({len(hosts)} hosts)" if len(hosts) > 1 else f" on {hosts[0]}"),
                                 "patch/config", hosts, g, score, effort, _why(g, cfg), steps, vf, cves))
    items = _merge_same_source(_merge_same_cve(items))
    items.sort(key=lambda i: (-i.per_hour, i.id))
    return items


def _merge_same_cve(items):
    """A package flagged in an image and the same CVE confirmed live on a host are one problem, not two: keep one fix."""
    pk = [i for i in items if i.kind == "package upgrade"]
    first_with = {}  # CVE -> position of the first package fix that lists it (a lookup instead of scanning every fix)
    for pos, p in enumerate(pk):
        for c in p.cves:
            first_with.setdefault(c, pos)
    out = []
    for it in items:
        if it.kind != "package upgrade":
            hits = [first_with[c] for c in it.cves if c in first_with]
            host = pk[min(hits)] if hits else None
            if host:
                host.where = host.where + [f"live: {w}" for w in it.where]
                host.findings = host.findings + it.findings
                host.score = max(host.score, it.score)  # same vulnerability seen twice: not double counted
                host.why = [w for w in host.why if not w.startswith("It is installed")] + \
                           ["The same vulnerability was also confirmed on a running service by an active check, so it is reachable."] \
                           + [w for w in it.why if w not in host.why and not w.startswith("A scanner confirmed")]
                host.verify += " " + it.verify
                continue
        out.append(it)
    return out


def _merge_same_source(items):
    """Packages built from one source (php7.0, php7.0-cli, libapache2-mod-php7.0 ...) carry the same CVEs.
    One upgrade fixes them all, so list it once and count the risk once."""
    groups = {}
    for it in items:
        if it.kind == "package upgrade" and len(it.cves) >= 2:
            groups.setdefault((tuple(it.where), tuple(it.cves)), []).append(it)
    drop = set()
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda m: (len(m.id), m.id))
        keep = members[0]
        names = [m.id.rsplit(":", 1)[-1] for m in members]
        art = keep.where[0]
        keep.title = f"Upgrade {len(members)} related packages ({', '.join(names[:4])}{', ...' if len(names) > 4 else ''}) in {art}"
        keep.findings = [f for m in members for f in m.findings]
        keep.score = max(m.score for m in members)  # same vulnerabilities, one upgrade: not counted per package
        keep.effort = max(m.effort for m in members)
        keep.steps = [f"Update these packages together: {', '.join(names)}. They share the same vulnerabilities, so one rebuild or `apt upgrade` covers them.",
                      keep.steps[-1]]
        keep.verify = members[0].verify
        keep.id = f"pkgset:{art}:{names[0]}"
        drop.update(id(m) for m in members[1:])
    return [i for i in items if id(i) not in drop]


def ticket(item, header=True):
    lines = ([f"**{item.title}**", ""] if header else []) + ["**Why now**"] + [f"- {w}" for w in item.why]
    lines += ["", "**What to do**"] + [f"{k}. {s}" for k, s in enumerate(item.steps, 1)]
    lines += ["", "**Where**", "- " + "\n- ".join(item.where[:15])]
    if item.cves:
        lines += ["", "**References**", "- " + ", ".join(item.cves[:15])]
    lines += ["", "**How to check it is fixed**", f"- {item.verify}", "", f"Estimated effort: about {item.effort:.1f} hour(s) (a rough estimate).",
              "_Generated by RedForge X._"]
    return "\n".join(lines)


def markdown(items, top=3):
    out = ["# Fix these things this week", "", f"_{NOTE}_", ""]
    for n, it in enumerate(items[:top], 1):
        out += [f"## {n}. {it.title}", "", ticket(it, header=False), ""]
    if len(items) > top:
        out.append(f"{len(items) - top} more fix(es) ranked lower; run with --top {len(items)} to see all.")
    if not items:
        out.append("No open findings. Nothing to fix this week.")
    return "\n".join(out)


def html_page(items, top=3, title="Fix these things this week"):
    e = html.escape
    cards = []
    for n, it in enumerate(items[:top], 1):
        t = ticket(it)
        cards.append(
            f'<section><h2><span class="n">{n}</span> {e(it.title)}</h2>'
            f'<p class="meta">{len(it.findings)} finding(s) &middot; about {it.effort:.1f}h &middot; {e(it.kind)}</p>'
            f'<h3>Why now</h3><ul>{"".join(f"<li>{e(w)}</li>" for w in it.why)}</ul>'
            f'<h3>Ticket (copy and paste)</h3><textarea readonly rows="14" id="t{n}">{e(t)}</textarea>'
            f'<button type="button" data-t="t{n}">Copy ticket</button></section>')
    body = "".join(cards) or "<p>No open findings. Nothing to fix this week.</p>"
    more = f"<p class='meta'>{len(items) - top} more fix(es) ranked lower.</p>" if len(items) > top else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><style>
:root{{--bg:#f7f7f5;--fg:#1d1d1b;--card:#fff;--line:#ddd;--accent:#b3261e}}
@media(prefers-color-scheme:dark){{:root{{--bg:#161616;--fg:#eee;--card:#212121;--line:#3a3a3a;--accent:#ff8a80}}}}
body{{font:16px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:760px;margin:0 auto;padding:24px 16px}}
section{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:16px 0}}
h1{{margin:0 0 4px}}h2{{font-size:1.15rem;margin:0}}.n{{display:inline-block;background:var(--accent);color:#fff;border-radius:50%;width:1.6em;height:1.6em;text-align:center}}
.meta,.note{{color:#888;font-size:.9rem}}textarea{{width:100%;box-sizing:border-box;font:13px/1.4 ui-monospace,monospace;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px}}
button{{margin-top:6px;padding:6px 12px}}</style></head><body><h1>{e(title)}</h1><p class="note">{e(NOTE)}</p>{body}{more}
<script>document.querySelectorAll("button[data-t]").forEach(function(b){{b.onclick=function(){{var t=document.getElementById(b.dataset.t);t.select();try{{navigator.clipboard.writeText(t.value)}}catch(x){{document.execCommand("copy")}}b.textContent="Copied"}}}});</script></body></html>"""


# ---- pull request risk change --------------------------------------------------------------------
MARKER = "<!-- redforge-pr-comment -->"


def _key(f):
    src = f.evidence[0]["source"] if f.evidence else ""
    if src == "trivy":
        return ("trivy", tuple(f.cves) or (f.title,), f.product, f.version)  # ignore artifact name: PR base/head scan different paths
    return (f.ip, f.port, f.tag, f.title)


def compare(base, head, cfg):
    bk = {_key(f): f for f in base}
    hk = {_key(f): f for f in head}
    new = [hk[k] for k in hk if k not in bk]
    gone = [bk[k] for k in bk if k not in hk]
    rb = sum(risk(f, cfg)[0] for f in bk.values())
    rh = sum(risk(f, cfg)[0] for f in hk.values())
    new.sort(key=lambda f: -risk(f, cfg)[0])
    return {"new": new, "gone": gone, "risk_base": rb, "risk_head": rh, "n_base": len(bk), "n_head": len(hk)}


def pr_markdown(c, cfg, fail_over=None):
    d = c["risk_head"] - c["risk_base"]
    arrow = "up" if d > 0.005 else "down" if d < -0.005 else "unchanged"
    out = [MARKER, "## RedForge: risk change in this pull request", "",
           f"**Risk score {c['risk_base']:.2f} -> {c['risk_head']:.2f} ({arrow}{'' if arrow == 'unchanged' else f', {d:+.2f}'})** "
           f"- findings {c['n_base']} -> {c['n_head']} ({len(c['new'])} new, {len(c['gone'])} fixed)", ""]
    if c["new"]:
        out += ["**New in this PR (worst first)**", "", "| finding | severity input | risk |", "|---|---|---|"]
        for f in c["new"][:10]:
            r, _, pub = risk(f, cfg)
            out.append(f"| {f.title.replace('|', '/')}{' (exploit public)' if pub else ''} | CVSS {f.cvss or '?'} | {r:.2f} |")
        if len(c["new"]) > 10:
            out.append(f"\n...and {len(c['new']) - 10} more.")
        out.append("")
    if c["gone"]:
        out.append(f"**Fixed by this PR:** {len(c['gone'])} finding(s).\n")
    if fail_over is not None:
        out.append(f"Gate: fails if risk rises by more than {fail_over:g}. " + ("**FAILED**" if d > fail_over else "Passed."))
        out.append("")
    out.append(f"_{NOTE} Score = sum over findings of CVSS/10 x exploit maturity x confidence x exposure; it is a relative number, not a probability._")
    return "\n".join(out)

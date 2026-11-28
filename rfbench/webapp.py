"""Static assets for the local what-if dashboard (served by `rfbench serve` at /app). No external requests, no innerHTML."""

APP_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RedForge X - what-if</title>
<style>
:root{--bg:#fff;--fg:#1c2330;--mut:#5b6678;--card:#f5f7fa;--line:#d9dee7;--acc:#1f5fbf;--good:#1a7f4b;--bad:#c0262d}
@media (prefers-color-scheme:dark){:root{--bg:#10151d;--fg:#e6eaf0;--mut:#9aa6b8;--card:#18202b;--line:#2b3646;--acc:#6aa5ff;--good:#4cc38a;--bad:#ff6b6b}}
*{box-sizing:border-box}body{margin:0;padding:20px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;max-width:1100px;margin:auto}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:26px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}
.mut{color:var(--mut)}table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}.kpi{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:200px}
.card b{display:block;font-size:22px}.bar{height:14px;background:var(--line);border-radius:7px;overflow:hidden;margin-top:6px}.bar>div{height:100%;background:var(--acc);transition:width .25s}
button{font:inherit;padding:5px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);cursor:pointer}button:hover{border-color:var(--acc)}
.good{color:var(--good);font-weight:600}.bad{color:var(--bad);font-weight:600}.wrap{overflow-x:auto}code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
</style></head><body>
<h1>RedForge X - what-if</h1><div class="mut" id="sub">loading...</div>
<div class="bad" id="err" role="alert"></div>
<div class="kpi"><div class="card"><span class="mut">Expected loss now</span><b id="k-before">-</b></div>
<div class="card"><span class="mut">After selected fixes</span><b id="k-after">-</b><div class="bar"><div id="bar" style="width:100%"></div></div></div>
<div class="card"><span class="mut">Effort selected</span><b id="k-effort">0.0 h</b></div></div>
<p><button id="apply-plan">Select quick-win plan</button> <button id="clear">Clear</button>
<a href="/" class="mut">full report</a></p>
<h2>Probability of reaching each crown jewel</h2><div class="wrap"><table><thead><tr><th>Persona</th><th>Crown jewel</th><th>Before</th><th>After</th></tr></thead><tbody id="result"></tbody></table></div>
<h2>Candidate fixes</h2><div class="wrap"><table><thead><tr><th></th><th>Fix</th><th>Kind</th><th>Effort</th></tr></thead><tbody id="fixes"></tbody></table></div>
<h2>Which check to run next</h2><div class="wrap"><table><thead><tr><th>Finding</th><th>Where</th><th>Tag</th><th>Confidence</th><th>How</th><th>Cost</th></tr></thead><tbody id="checks"></tbody></table></div>
<script src="/app.js"></script></body></html>
"""

APP_JS = r"""
"use strict";
(function () {
  var $ = function (id) { return document.getElementById(id); };
  function get(url) {
    return fetch(url).then(function (r) {
      if (!r.ok) { throw new Error(url + " -> HTTP " + r.status); }
      return r.json();
    });
  }
  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    if (cls) { e.className = cls; }
    return e;
  }
  function money(x) { return Math.round(x).toLocaleString("en-US"); }
  function pct(x) { return (x * 100).toFixed(1) + "%"; }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function showError(e) { $("err").textContent = "Error: " + (e && e.message ? e.message : e); }

  var fixes = [], selected = {}, summary = null, plan = null, seq = 0;

  function selectedIds() { return Object.keys(selected).filter(function (k) { return selected[k]; }); }

  function effort() {
    var t = 0;
    fixes.forEach(function (f) { if (selected[f.id]) { t += f.effort; } });
    return t;
  }

  function renderJewels(rows) {
    var body = $("result");
    clear(body);
    rows.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", r.persona));
      tr.appendChild(el("td", r.jewel));
      tr.appendChild(el("td", pct(r.before)));
      var after = el("td", pct(r.after), r.after < r.before ? "good" : "");
      tr.appendChild(after);
      body.appendChild(tr);
    });
  }

  function baselineRows() {
    var rows = [];
    Object.keys(summary.jewels).forEach(function (persona) {
      Object.keys(summary.jewels[persona]).forEach(function (j) {
        var p = summary.jewels[persona][j].p;
        rows.push({ persona: persona, jewel: j, before: p, after: p });
      });
    });
    return rows;
  }

  function render(result) {
    var before = summary.expected_loss.mean;
    var after = result ? result.after : before;
    $("k-before").textContent = money(before);
    $("k-after").textContent = money(after);
    $("k-effort").textContent = effort().toFixed(1) + " h";
    $("bar").style.width = (before > 0 ? Math.max(0, Math.min(100, (after / before) * 100)) : 0) + "%";
    renderJewels(result ? result.jewels : baselineRows());
  }

  function refresh() {
    var ids = selectedIds();
    var mine = ++seq;
    $("err").textContent = "";
    if (ids.length === 0) { render(null); return; }
    get("/api/whatif?fix=" + encodeURIComponent(ids.join(","))).then(function (r) {
      if (mine === seq) { render(r); }
    }).catch(showError);
  }

  function renderFixes() {
    var body = $("fixes");
    clear(body);
    fixes.forEach(function (f) {
      var tr = el("tr");
      var td = el("td");
      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = !!selected[f.id];
      cb.setAttribute("aria-label", "apply " + f.id);
      cb.addEventListener("change", function () { selected[f.id] = cb.checked; refresh(); });
      td.appendChild(cb);
      tr.appendChild(td);
      var name = el("td");
      name.appendChild(el("code", f.id));
      name.appendChild(document.createElement("br"));
      name.appendChild(document.createTextNode(f.name));
      tr.appendChild(name);
      tr.appendChild(el("td", f.kind));
      tr.appendChild(el("td", f.effort.toFixed(1) + " h"));
      body.appendChild(tr);
    });
  }

  function renderChecks(rows) {
    var body = $("checks");
    clear(body);
    rows.forEach(function (c) {
      var tr = el("tr");
      tr.appendChild(el("td", c.finding));
      tr.appendChild(el("td", c.host + ":" + (c.port === null || c.port === undefined ? "-" : c.port)));
      tr.appendChild(el("td", c.tag));
      tr.appendChild(el("td", c.confidence.toFixed(2)));
      tr.appendChild(el("td", c.method));
      tr.appendChild(el("td", c.cost_h + " h"));
      body.appendChild(tr);
    });
  }

  Promise.all([get("/api/summary"), get("/api/fixes"), get("/api/plan"), get("/api/next-checks")]).then(function (all) {
    summary = all[0]; fixes = all[1]; plan = all[2];
    $("sub").textContent = "Engagement " + summary.engagement + " - " + summary.runs + " seeded runs per persona - correlation " + summary.correlation;
    renderFixes();
    renderChecks(all[3]);
    render(null);
    $("apply-plan").addEventListener("click", function () {
      selected = {};
      plan.quick_wins.forEach(function (s) { selected[s.fix] = true; });
      renderFixes();
      refresh();
    });
    $("clear").addEventListener("click", function () { selected = {}; renderFixes(); refresh(); });
  }).catch(showError);
})();
"""

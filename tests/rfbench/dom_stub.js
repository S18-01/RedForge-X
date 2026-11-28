// Runs the real dashboard script (APP_JS) against a minimal DOM stub and a live redforge server.
const [base, appPath] = process.argv.slice(2);
const realFetch = globalThis.fetch;
globalThis.fetch = (u, o) => realFetch(base + u, o);
function makeEl(tag) {
  const e = {
    tag, children: [], _text: "", style: {}, className: "", attrs: {}, listeners: {}, checked: false, type: "",
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
    get firstChild() { return this.children[0] || null; },
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(t, f) { this.listeners[t] = f; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(""); },
  };
  return e;
}
const byId = {};
globalThis.document = {
  getElementById(id) { return (byId[id] = byId[id] || makeEl("#" + id)); },
  createElement(t) { return makeEl(t); },
  createTextNode(t) { return { textContent: String(t) }; },
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  require(appPath);
  const $ = id => document.getElementById(id);
  for (let i = 0; i < 100 && ($("k-before").textContent === "" || $("k-before").textContent === "-" ); i++) await sleep(50);
  const out = { err: $("err").textContent, before: $("k-before").textContent, fixRows: $("fixes").children.length,
                checkRows: $("checks").children.length, jewelRows: $("result").children.length };
  $("apply-plan").listeners.click();
  for (let i = 0; i < 100 && $("k-after").textContent === out.before; i++) await sleep(50);
  out.after = $("k-after").textContent; out.effort = $("k-effort").textContent; out.barWidth = $("bar").style.width;
  const firstCb = $("fixes").children[0].children[0].children[0];
  out.firstChecked = firstCb.checked;
  $("clear").listeners.click();
  await sleep(100);
  out.afterClear = $("k-after").textContent;
  out.errEnd = $("err").textContent;
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(e => { console.log(JSON.stringify({ crash: String(e) })); process.exit(1); });

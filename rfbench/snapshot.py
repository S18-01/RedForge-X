"""Snapshots, retest diff, and the risk clock.

* `take`   stores the findings, the intel rows they depend on, and the simulated risk at a point in time.
* `diff`   compares two snapshots: new / gone / closed / regressed findings, confidence moves, and the risk delta.
* `clock`  re-scores the CURRENT findings under new threat intel (EPSS / KEV / Metasploit) versus the intel stored in a snapshot,
           with the same seed, so a change in risk is caused by the intel and not by sampling noise. No rescan is needed.
"""
from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

from . import ledger
from .analysis import Analysis
from .intel import Intel


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _jewel_probs(an):
    c = an.sim.evaluate()
    return c, {s.persona.name: {j.name: c.per_persona[s.persona.name].p(j.name)[0] for j in an.model.jewels} for s in an.sim.sims}


def take(store, an, label="", ts=None):
    c, jewels = _jewel_probs(an)
    findings = {f.id: {"host": f.ip, "port": f.port, "tag": f.tag, "title": f.title, "status": f.status,
                       "confidence": round(f.confidence, 4), "cves": list(f.cves)} for f in store.findings()}
    cves = sorted({c_ for f in findings.values() for c_ in f["cves"]})
    intel = {cve: an.cfg.intel.get(cve) for cve in cves if an.cfg.intel.get(cve)}
    payload = {"engagement": an.eng.name, "runs": an.runs, "seed": an.seed, "rho": an.rho, "loss": c.loss_mean, "loss_se": c.loss_se,
               "jewels": jewels, "findings": findings, "intel": intel}
    sid = store.add_snapshot(label, payload, ts or _now())
    ledger.append(store, "snapshot", {"id": sid, "label": label, "loss": round(c.loss_mean, 2), "findings": len(findings)})
    return sid, payload


def diff(a, b):
    fa, fb = a["findings"], b["findings"]
    out = {"new": [], "gone": [], "closed": [], "regressed": [], "reopened": [], "confidence": [], "loss": (a["loss"], b["loss"]), "jewels": {}}
    for fid in sorted(set(fb) - set(fa)):
        out["new"].append(fid)
    for fid in sorted(set(fa) - set(fb)):
        out["gone"].append(fid)
    for fid in sorted(set(fa) & set(fb)):
        x, y = fa[fid], fb[fid]
        if y["status"] == "verified_closed" and x["status"] != "verified_closed":
            out["closed"].append(fid)
        elif y["status"] == "regressed" and x["status"] != "regressed":
            out["regressed"].append(fid)
        elif x["status"] == "verified_closed" and y["status"] not in ("verified_closed", "regressed"):
            out["reopened"].append(fid)
        if abs(y["confidence"] - x["confidence"]) >= 0.01:
            out["confidence"].append((fid, x["confidence"], y["confidence"]))
    for per, js in b["jewels"].items():
        for j, p in js.items():
            out["jewels"][(per, j)] = (a["jewels"].get(per, {}).get(j), p)
    return out


def clock(store, eng, cfg_new, snap, runs=None, seed=None, rho=None):
    """Same findings, same seed: risk under the snapshot's intel vs under cfg_new.intel."""
    cfg_old = dataclasses.replace(cfg_new, intel=Intel({k: dict(v) for k, v in snap["intel"].items()}))
    kw = dict(runs=runs or snap["runs"], seed=snap["seed"] if seed is None else seed, rho=snap["rho"] if rho is None else rho)
    an_old, an_new = Analysis(store, eng, cfg_old, **kw), Analysis(store, eng, cfg_new, **kw)
    c_old, j_old = _jewel_probs(an_old)
    c_new, j_new = _jewel_probs(an_new)
    changes, missing = [], []
    cves = sorted({c for f in an_new.findings for c in f.cves})
    for cve in cves:
        o, n = cfg_old.intel.get(cve), cfg_new.intel.get(cve)
        if o == n:
            continue
        if o is not None and n is None:
            missing.append(cve)  # the new feed has no row at all: usually an incomplete feed, not "the threat vanished"
        o = o or {"epss": 0.0, "kev": 0, "msf": 0}
        n = n or {"epss": 0.0, "kev": 0, "msf": 0}
        notes = []
        if abs(n["epss"] - o["epss"]) >= 0.05:
            notes.append(f"EPSS {o['epss']:.2f} -> {n['epss']:.2f}")
        if n["kev"] != o["kev"]:
            notes.append("added to KEV" if n["kev"] else "removed from KEV")
        if n["msf"] != o["msf"]:
            notes.append("Metasploit module appeared" if n["msf"] else "Metasploit module gone")
        if notes:
            hosts = sorted({an_new.name(f.ip) for f in an_new.findings if cve in f.cves})
            changes.append({"cve": cve, "notes": notes, "hosts": hosts})
    moves = []
    for io, inw in zip(an_old.model.instances, an_new.model.instances):
        for po, pn in zip(an_old.model.personas, an_new.model.personas):
            a, b = an_old.model.instance_p(io, po), an_new.model.instance_p(inw, pn)
            if abs(a - b) >= 0.02:
                moves.append({"persona": pn.name, "step": f"{inw.rule_name} on {an_new.name(inw.target)}", "p_old": a, "p_new": b})
    moves.sort(key=lambda m: -abs(m["p_new"] - m["p_old"]))
    return {"loss_old": c_old.loss_mean, "loss_new": c_new.loss_mean, "ci_old": c_old.ci(), "ci_new": c_new.ci(),
            "se": (c_old.loss_se, c_new.loss_se), "jewels_old": j_old, "jewels_new": j_new, "cve_changes": changes, "step_moves": moves[:8],
            "missing_in_new": missing, "msf_dropped": sum(1 for c in changes if any("Metasploit module gone" in n for n in c["notes"]))}

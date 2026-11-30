from rfbench.trends import compare, pick_previous


def f(host, comp, cve):
    return {"host": host, "component": comp, "vulnerability": cve, "title": cve}


def test_new_fixed_unchanged():
    old = [f("img", "libssl3", "CVE-1"), f("img", "curl", "CVE-2"), f("img", "zlib", "CVE-3")]
    new = [f("img", "curl", "CVE-2"), f("img", "zlib", "CVE-3"), f("img", "libxml2", "CVE-4")]
    r = compare(old, new)
    assert (r["new_count"], r["fixed_count"], r["unchanged_count"]) == (1, 1, 2)
    assert r["fixed"][0]["vulnerability"] == "CVE-1" and r["new"][0]["vulnerability"] == "CVE-4"


def test_host_not_rescanned_is_not_reported_fixed():
    old = [f("a", "p", "CVE-1"), f("b", "p", "CVE-2")]
    new = [f("a", "p", "CVE-1")]
    r = compare(old, new)
    assert r["fixed_count"] == 0 and r["hosts_compared"] == ["a"]


def test_no_overlap_compares_nothing():
    r = compare([f("a", "p", "CVE-1")], [f("b", "p", "CVE-2")])
    assert (r["new_count"], r["fixed_count"], r["unchanged_count"]) == (0, 0, 0)


def test_pick_previous_skips_other_targets():
    scans = [{"id": "3", "when": 3, "hosts": {"juice"}}, {"id": "2", "when": 2, "hosts": {"nginx"}},
             {"id": "1", "when": 1, "hosts": {"juice", "x"}}]
    latest, prev = pick_previous(scans)
    assert latest["id"] == "3" and prev["id"] == "1"
    assert pick_previous([scans[0], scans[1]])[1] is None
    assert pick_previous([]) == (None, None)

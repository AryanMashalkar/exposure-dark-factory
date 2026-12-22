import hashlib
import json

import pytest

from exposure.state import canon
from conftest import RESET


def R(api, pkg, ver, requires="__absent__", eco=None, day=0):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    if requires != "__absent__":
        b["requires"] = requires
    return api.call("POST", "/releases", "feed", b)


def rq(pkg, lo=None, hi=None):
    return {"package": pkg, "range": {"introduced": lo, "fixed": hi}}


def adv(api, aid, pkg, lo, hi, sev=75, day=0):
    r = api.call("POST", "/advisories", "feed", {"advisory_id": aid, "package": pkg, "severity": sev,
                 "likelihood": 100, "day": day, "ranges": [{"introduced": lo, "fixed": hi}]})
    assert r.status_code == 201, r.text


def scan(api, dep, pkgs, day):
    r = api.call("POST", "/deployments/%s/scans" % dep, "scan",
                 {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
    assert r.status_code == 200, r.text


def plan(api, day, slots):
    r = api.call("POST", "/plans", "ops", {"day": day, "slots": slots})
    assert r.status_code == 201, r.text
    return [(u["deployment_id"], u["package"], u["version"]) for u in r.json()["plan"]["upgrades"]]


def spec_fleet(api):
    for v, req in (("1.0.0", None), ("1.1.0", None), ("2.0.0", None)):
        assert R(api, "libz", v).status_code == 201
    assert R(api, "api", "1.0.0", [rq("libz", None, "1.1.0")]).status_code == 201
    assert R(api, "worker", "1.0.0", [rq("libz", None, "1.1.0")]).status_code == 201
    assert R(api, "api", "2.0.0", [rq("libz", "1.1.0", None)]).status_code == 201
    assert R(api, "worker", "2.0.0", [rq("libz", "1.1.0", "2.0.0")]).status_code == 201
    adv(api, "A1", "libz", None, "1.1.0")
    scan(api, "d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 1)


def test_requires_validation(api):
    assert R(api, "app", "1.0.0", []).json()["release"]["requires"] == []
    assert R(api, "app", "1.0.1").json()["release"]["requires"] == []
    bad = [None, "x", [rq("app")], [rq("libz"), rq("libz")], [dict(rq("libz"), ecosystem="plain")],
           [rq("libz", "2.0.0", "1.0.0")], [rq("libz", "bad")], [rq("Bad Name")],
           [{"package": "libz"}], [rq("p%d" % i) for i in range(11)], [{"package": "libz", "range": {"introduced": None}}]]
    for i, b in enumerate(bad):
        r = R(api, "app", "3.%d.0" % i, b)
        assert r.status_code == 422, (b, r.text)
    ok = R(api, "app", "4.0.0", [rq("p%d" % i) for i in range(10)])
    assert ok.status_code == 201


def test_via_chain_cycle_and_multi_top(api):
    R(api, "a", "1.0.0", [rq("b")])
    R(api, "b", "1.0.0", [rq("c")])
    R(api, "c", "1.0.0")
    R(api, "w", "1.0.0", [rq("c", "9.0.0")])
    R(api, "x", "1.0.0", [rq("y")])
    R(api, "y", "1.0.0", [rq("x")])
    adv(api, "A1", "c", None, None)
    adv(api, "A2", "x", None, None)
    scan(api, "d1", [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0"), ("w", "1.0.0"), ("x", "1.0.0"), ("y", "1.0.0")], 1)
    ex = {e["advisory_id"]: e for e in api.call("GET", "/exposures", "ops").json()["exposures"]}
    assert ex["A1"]["via"] == ["a", "w"]       # w's requirement does not hold, still an edge (D27)
    assert ex["A2"]["via"] == []               # pure cycle
    scan(api, "d1", [("c", "1.0.0")], 2)
    ex = api.call("GET", "/exposures", "ops").json()["exposures"]
    assert [e["via"] for e in ex] == [["c"]]


def test_spec_example_slots(api):
    spec_fleet(api)
    assert plan(api, 3, 2) == []              # 2 slots: no bundle fits
    api.reset()
    spec_fleet(api)
    up = plan(api, 3, 3)
    assert up == [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")]


def test_plan_rule3_not_running_requirement(api):
    R(api, "libz", "1.0.0")
    R(api, "libz", "1.1.0")
    R(api, "app", "1.0.0")
    R(api, "app", "2.0.0", [rq("other")])      # other is not run: upgrade not allowed
    adv(api, "A1", "app", None, "2.0.0")
    adv(api, "A2", "libz", None, "1.1.0")
    scan(api, "d1", [("app", "1.0.0"), ("libz", "1.0.0")], 1)
    assert plan(api, 3, 5) == [("d1", "libz", "1.1.0")]


def test_as_of_history(api):
    R(api, "libz", "1.0.0")
    R(api, "libz", "1.1.0")
    adv(api, "A1", "libz", None, "1.1.0", day=2)
    scan(api, "d1", [("libz", "1.0.0")], 4)
    api.call("POST", "/advisories/A1/exploited", "feed", {"day": 6})
    api.call("POST", "/deployments/d1/changes", "ops", {"day": 7, "criticality": 5})
    scan(api, "d1", [("libz", "1.1.0")], 9)
    api.call("POST", "/releases", "feed", {"package": "zz", "version": "1.0.0", "day": 12})
    g = lambda p: api.call("GET", p, "ops")
    assert g("/exposures?as_of=3").json() == {"exposures": [], "has_more": False}
    e5 = g("/exposures?as_of=5").json()["exposures"]
    assert len(e5) == 1 and e5[0]["exploited"] is False and e5[0]["opened_day"] == 4
    assert g("/summary?as_of=5").json() == {"day": 5, "open_exposures": 1, "overdue": 0,
                                            "exploited_open": 0, "risk": 3 * 75}
    assert g("/summary?as_of=6").json()["risk"] == 3 * 75 * 10
    assert g("/summary?as_of=8").json()["risk"] == 5 * 75 * 10
    assert g("/exposures?as_of=9").json()["exposures"] == []
    assert g("/exposures?as_of=12").json() == g("/exposures").json()
    d3 = g("/deployments/d1?as_of=3").json()["deployment"]
    assert d3["packages"] == [] and d3["last_scan_day"] is None and d3["criticality"] == 3
    d8 = g("/deployments/d1?as_of=8").json()["deployment"]
    assert d8["packages"][0]["version"] == "1.0.0" and d8["last_scan_day"] == 4 and d8["criticality"] == 5
    for bad in ("13", "-1", "+1", "01", "1.0", "x", "", "99999999999999999999"):
        assert g("/exposures?as_of=" + bad).status_code == 422, bad
        assert g("/summary?as_of=" + bad).status_code == 422, bad
        assert g("/deployments/d1?as_of=" + bad).status_code == 422, bad
    assert g("/deployments/nope?as_of=x").status_code == 404
    assert api.call("GET", "/exposures?as_of=5&limit=0", "ops").status_code == 422
    assert api.call("GET", "/summary?as_of=5", "tt1").status_code == 403
    assert api.call("GET", "/deployments/d2?as_of=5", "tt1").status_code == 404


def _old_doc(api, version):
    doc = api.call("GET", "/_test/export").json()
    events = json.loads(json.dumps(doc["events"]))
    for ev in events:
        if ev.get("k") == "release":
            ev.pop("requires", None)
        i = ev.get("idem")
        if i and i["path"] == "/releases" and "release" in i["resp"]:
            i["resp"]["release"].pop("requires", None)
    payload = {"reset": doc["reset"], "events": events}
    return {"format": "exposure-export", "version": version, "reset": doc["reset"], "events": events,
            "checksum": hashlib.sha256(canon(payload).encode()).hexdigest()}, events


def test_import_old_export_floor_and_roundtrip(api):
    R(api, "libz", "1.0.0")
    adv(api, "A1", "libz", None, "2.0.0", day=2)
    scan(api, "d1", [("libz", "1.0.0")], 5)
    doc, events = _old_doc(api, 2)
    assert api.c.post("/_test/import", json=doc).status_code == 204
    g = lambda p: api.call("GET", p, "ops")
    assert g("/summary?as_of=4").status_code == 422
    assert g("/summary?as_of=5").status_code == 200
    # stored response replays exactly as stored (no requires added)
    r = api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}, key="k1")
    assert r.status_code == 201 and "requires" not in r.json()["release"]
    # new history extends normally and survives export/import
    scan(api, "d1", [], 7)
    out = api.call("GET", "/_test/export").json()
    assert out["version"] == 4
    assert api.c.post("/_test/import", json=out).status_code == 204
    assert g("/summary?as_of=6").json()["open_exposures"] == 1
    assert g("/summary?as_of=7").json()["open_exposures"] == 0
    assert g("/summary?as_of=4").status_code == 422
    bad = dict(out, checksum="0" * 64)
    assert api.c.post("/_test/import", json=bad).status_code == 422
    api.reset()
    assert g("/summary?as_of=0").status_code == 200


def test_pagination_with_as_of(api):
    R(api, "libz", "1.0.0")
    for i in range(5):
        adv(api, "A%d" % i, "libz", None, "2.0.0")
    scan(api, "d1", [("libz", "1.0.0")], 1)
    scan(api, "d2", [("libz", "1.0.0")], 2)
    api.call("POST", "/releases", "feed", {"package": "q", "version": "1.0.0", "day": 3})
    allx = api.call("GET", "/exposures?as_of=2", "ops").json()["exposures"]
    assert len(allx) == 10
    got, after = [], None
    while True:
        p = "/exposures?as_of=2&limit=3" + ("&after=" + after if after else "")
        r = api.call("GET", p, "ops").json()
        got += r["exposures"]
        if not r["has_more"]:
            break
        last = r["exposures"][-1]
        after = last["deployment_id"] + "/" + last["advisory_id"]
    assert got == allx
    assert api.call("GET", "/exposures?as_of=1", "ops").json()["exposures"].__len__() == 5

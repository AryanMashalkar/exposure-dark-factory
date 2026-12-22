"""Stage-1 regression (copy of the frozen stage-1 verifier suite; run with NORM=1).
Run: TARGET=host:port CONTAINER=name python3 test_blind.py [-k substr]
HTTP only; written from the specification before reading any implementation."""
import sys, json, random, threading, time, traceback
from vlib import *

LAT = []


def check(c, msg="assert"):
    if not c:
        raise AssertionError(msg)


def eq(a, b, msg=""):
    if a != b:
        raise AssertionError("%s expected %r got %r" % (msg, b, a))


def base():
    reset()
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.10.0", "1.9.0"]:
        s, _ = release("libz", v, 0)
        eq(s, 201)
    for v in ["1.0.0", "2.0.0"]:
        release("libq", v, 0)


def err(s_j, status, code):
    s, j = s_j
    eq(s, status, "status %s" % (j,))
    eq(j["error"]["code"], code)
    check(set(j.keys()) == {"error"} and set(j["error"].keys()) == {"code", "message"}, "error shape")


def exp_map(token=OPS, q=""):
    s, j = exposures(token, q)
    eq(s, 200, j)
    return j["exposures"]


# ---------------- REQ-002/013 auth
def t_health():
    "REQ-002"
    eq(call("GET", "/health")[0], 200)


def t_auth_matrix():
    "REQ-013"
    base()
    eps = [("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 0}),
           ("POST", "/advisories", {"advisory_id": "Z", "package": "x", "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 0}),
           ("POST", "/advisories/A/exploited", {"day": 0}),
           ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
           ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}),
           ("POST", "/plans", {"day": 0, "slots": 1}),
           ("POST", "/tokens", {"team_id": "t1", "token": "zz", "day": 0}),
           ("GET", "/exposures", None), ("GET", "/summary", None), ("GET", "/deployments/d1", None), ("GET", "/advisories/A", None)]
    for m, p, b in eps:
        err(call(m, p, b, None, key()), 401, "unauthenticated")
        err(call(m, p, b, "nope", key()), 401, "unauthenticated")
        s, j = call(m, p, b, None, key(), headers={"Authorization": "Basic abc"})
        eq(s, 401, p)
    allowed = {"/releases": FEED, "/advisories": FEED, "/advisories/A/exploited": FEED, "/deployments/d1/scans": SCAN,
               "/deployments/d1/changes": OPS, "/plans": OPS, "/tokens": OPS, "/summary": OPS, "/advisories/A": OPS}
    for m, p, b in eps:
        if p in allowed:
            for t in [FEED, SCAN, OPS, T1]:
                if t != allowed[p]:
                    err(call(m, p, b, t, key()), 403, "forbidden")
    err(get("/exposures", FEED), 403, "forbidden")
    err(get("/exposures", SCAN), 403, "forbidden")
    err(get("/deployments/d1", FEED), 403, "forbidden")
    err(call("POST", "/deployments/nope/scans", {"bad": 1}, FEED, key()), 403, "forbidden")
    err(get("/deployments/d3", T1), 404, "not_found")
    eq(get("/deployments/d1", T1)[0], 200)
    eq(get("/deployments/d1", OPS)[0], 200)
    err(get("/deployments/zzz", OPS), 404, "not_found")
    err(get("/deployments/zzz", T1), 404, "not_found")


# ---------------- validation
def t_validation_releases():
    "REQ-012/015"
    base()
    bad = ["01.0.0", "1.0", "1.0.0 ", " 1.0.0", "1.0.0\n", "1.0.0.0", "1.2.x", "v1.0.0", "1000000000.0.0", "1.0.-1", "", "1..0", "+1.0.0", "1.0.0-rc1"]
    for v in bad:
        err(release("libz", v, 0), 422, "validation_failed")
    for v in [1, None, 1.0, ["1.0.0"], True]:
        err(post("/releases", {"package": "libz", "version": v, "day": 0}, FEED), 422, "validation_failed")
    for pkg in ["", "-a", "A", "a_b", "a" * 65, "a b", 5, None]:
        err(post("/releases", {"package": pkg, "version": "9.0.0", "day": 0}, FEED), 422, "validation_failed")
    eq(release("a" * 64, "9.9.9", 0)[0], 201)
    eq(release("0", "999999999.999999999.999999999", 0)[0], 201)
    eq(release("z0-9", "0.0.0", 0)[0], 201)
    for d in [-1, 1.0, 1.5, True, "3", None]:
        err(post("/releases", {"package": "p2", "version": "1.0.0", "day": d}, FEED), 422, "validation_failed")
    err(post("/releases", {"package": "p2", "version": "1.0.0"}, FEED), 422, "validation_failed")
    err(post("/releases", {"package": "p2", "version": "1.0.0", "day": 0, "extra": 1}, FEED), 422, "validation_failed")
    err(post("/releases", [1, 2], FEED), 422, "validation_failed")
    err(post("/releases", None, FEED, raw="{not json"), 422, "validation_failed")
    err(post("/releases", None, FEED, raw=""), 422, "validation_failed")
    s, j = post("/releases", {"package": "p3", "version": "1.0.0", "day": 0}, FEED)
    eq(s, 201)
    eq(j, {"release": {"package": "p3", "version": "1.0.0", "day": 0}})


def t_idempotency_header_validation():
    "REQ-012/Idem"
    base()
    b = {"package": "hk", "version": "1.0.0", "day": 0}
    err(call("POST", "/releases", b, FEED, None), 422, "validation_failed")
    err(call("POST", "/releases", b, FEED, ""), 422, "validation_failed")
    err(call("POST", "/releases", b, FEED, "k" * 201), 422, "validation_failed")
    eq(call("POST", "/releases", b, FEED, "k" * 200)[0], 201)
    eq(call("POST", "/releases", {"package": "hk", "version": "1.0.1", "day": 0}, FEED, "k")[0], 201)
    err(call("POST", "/releases", b, None, None), 401, "unauthenticated")


def t_check_order():
    "REQ-010/014"
    base()
    eq(release("libz", "3.0.0", 10)[0], 201)
    err(post("/deployments/nope/scans", {"junk": 1}, SCAN), 404, "not_found")
    err(post("/releases", {"package": "libz", "version": "bad", "day": 2}, FEED), 422, "validation_failed")
    err(post("/releases", {"package": "libz", "version": "1.0.0", "day": 2}, FEED), 409, "stale_time")
    err(scan("d1", [("libz", "7.7.7")], 2), 409, "unknown_release")  # stage 4 (REQ-430): scans up to 14 days late are accepted into the state step
    eq(post("/plans", {"day": 10, "slots": 1}, OPS)[0], 201)
    err(post("/plans", {"day": 3, "slots": 1}, OPS), 409, "stale_time")
    err(post("/plans", {"day": 10, "slots": 1}, OPS), 409, "already_planned")
    eq(release("libz", "3.1.0", 10)[0], 201)
    err(release("libz", "1.0.0", 11), 409, "already_released")
    eq(summary()["day"], 10)  # refusal did not raise the day
    err(post("/releases", {"package": "libz", "version": "bad", "day": 99}, FEED), 422, "validation_failed")
    eq(summary()["day"], 10)
    eq(release("libz", "3.2.0", 12)[0], 201)
    eq(summary()["day"], 12)
    err(scan("d1", [("libz", "9.9.9")], 50), 409, "unknown_release")
    eq(summary()["day"], 12)


def t_release_dup():
    "REQ-040"
    base()
    err(release("libz", "1.0.0", 0), 409, "already_released")
    eq(release("libz", "1.0.1", 5)[0], 201)
    eq(release("newp", "1.0.0", 5)[0], 201)


def t_advisories():
    "REQ-050/051/052"
    base()
    s, j = advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 120, 3)
    eq(s, 201)
    eq(j, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None}})
    err(advisory("A1", "libz", [rng(None, None)], 1, 1, 4), 409, "already_exists")
    eq(get("/advisories/A1", OPS), (200, j))
    err(get("/advisories/nope", OPS), 404, "not_found")
    eq(advisory("NP", "nopackage", [rng(None, None)], 0, 0, 4)[0], 201)
    cases = [dict(ranges=[]), dict(ranges=[rng("1.2.0", "1.0.0")]), dict(ranges=[rng("1.0.0", "1.0.0")]), dict(ranges=[rng("x", None)]),
             dict(ranges=[{"introduced": "1.0.0"}]), dict(ranges=[{"introduced": "1.0.0", "fixed": None, "z": 1}]),
             dict(ranges=[rng(None, None)] * 11), dict(severity=101), dict(severity=-1), dict(likelihood=1001), dict(likelihood=-1),
             dict(severity=5.5), dict(severity=True), dict(advisory_id="bad id"), dict(advisory_id=""), dict(advisory_id="a" * 65), dict(package="BAD"),
             dict(extra=1), dict(ranges="x"), dict(ranges=[5])]
    for i, bad in enumerate(cases):
        b = {"advisory_id": "B%d" % i, "package": "libz", "ranges": [rng(None, None)], "severity": 5, "likelihood": 5, "day": 4}
        b.update(bad)
        err(post("/advisories", b, FEED), 422, "validation_failed")
    eq(advisory("R10", "libz", [rng("1.0.0", "1.1.0")] * 10, 100, 1000, 4)[0], 201)
    eq(advisory("ID.:_-" + "x" * 58, "libz", [rng(None, None)], 0, 0, 4)[0], 201)
    err(post("/advisories/nope/exploited", {"day": 5}, FEED), 404, "not_found")
    err(post("/advisories/A1/exploited", {"day": 5, "x": 1}, FEED), 422, "validation_failed")
    err(post("/advisories/A1/exploited", {}, FEED), 422, "validation_failed")
    s, j = post("/advisories/A1/exploited", {"day": 9}, FEED)
    eq(s, 200)
    eq(j["advisory"]["exploited_day"], 9)
    eq(j["advisory"]["published_day"], 3)
    err(post("/advisories/A1/exploited", {"day": 10}, FEED), 409, "already_exploited")
    eq(get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 9)


def t_scans():
    "REQ-060/061"
    base()
    s, j = get("/deployments/d1", OPS)
    eq(j, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None}})
    s, j = scan("d1", [("libz", "1.2.0"), ("libq", "1.0.0")], 4)
    eq(s, 200)
    eq(j["deployment"]["packages"], [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.2.0"}])
    eq(j["deployment"]["last_scan_day"], 4)
    err(scan("d1", [("libz", "1.0.0"), ("libz", "1.1.0")], 5), 422, "validation_failed")
    err(scan("d1", [("libz", "9.9.9")], 5), 409, "unknown_release")
    err(scan("d1", [("nopkg", "1.0.0")], 5), 409, "unknown_release")
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"][1]["version"], "1.2.0")
    err(post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}, SCAN), 422, "validation_failed")
    err(post("/deployments/d1/scans", {"day": 5}, SCAN), 422, "validation_failed")
    err(post("/deployments/d1/scans", {"day": 5, "packages": "x"}, SCAN), 422, "validation_failed")
    err(post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "01.0.0"}]}, SCAN), 422, "validation_failed")
    err(post("/deployments/nope/scans", {"day": 5, "packages": []}, SCAN), 404, "not_found")
    s, j = scan("d1", [], 6)
    eq(s, 200)
    eq(j["deployment"]["packages"], [])
    eq(j["deployment"]["last_scan_day"], 6)
    scan("d1", [("libz", "1.0.0")], 6)
    eq(get("/deployments/d1", T1)[1]["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])


def t_changes():
    "REQ-062"
    base()
    s, j = post("/deployments/d1/changes", {"day": 2, "criticality": 5}, OPS)
    eq(s, 200)
    eq(j["deployment"]["criticality"], 5)
    eq(j["deployment"]["windows"], [0, 3])
    s, j = post("/deployments/d1/changes", {"day": 2, "windows": [6, 2]}, OPS)
    eq(s, 200)
    eq(sorted(j["deployment"]["windows"]), [2, 6])
    s, j = post("/deployments/d1/changes", {"day": 3, "windows": [1], "criticality": 1}, OPS)
    eq(j["deployment"]["windows"], [1])
    eq(j["deployment"]["criticality"], 1)
    for b in [{"day": 3}, {"day": 3, "criticality": 0}, {"day": 3, "criticality": 6}, {"day": 3, "windows": []}, {"day": 3, "windows": [7]},
              {"day": 3, "windows": [1, 1]}, {"day": 3, "windows": [-1]}, {"day": 3, "criticality": "2"}, {"day": 3, "criticality": True},
              {"day": 3, "criticality": 2, "x": 1}, {"criticality": 2}]:
        err(post("/deployments/d1/changes", b, OPS), 422, "validation_failed")
    err(post("/deployments/nope/changes", {"day": 3, "criticality": 2}, OPS), 404, "not_found")
    err(post("/deployments/d1/changes", {"day": 1, "criticality": 2}, OPS), 409, "stale_time")
    eq(get("/deployments/d1", OPS)[1]["deployment"]["criticality"], 1)


def t_fixby_thresholds():
    "REQ-071"
    base()
    cases = [("S100", 100, 7), ("S90", 90, 7), ("S89", 89, 30), ("S70", 70, 30), ("S69", 69, 90), ("S40", 40, 90), ("S39", 39, 180), ("S0", 0, 180)]
    for a, sev, _ in cases:
        eq(advisory(a, "libz", [rng(None, "1.2.0")], sev, 1, 0)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 4)[0], 200)
    ex = {e["advisory_id"]: e for e in exp_map()}
    eq(len(ex), 8)
    for a, sev, add in cases:
        eq(ex[a], {"deployment_id": "d1", "advisory_id": a, "package": "libz", "version": "1.0.0", "opened_day": 4, "fix_by": 4 + add, "exploited": False, "overdue": False}, a)
    ids = [e["advisory_id"] for e in exp_map()]
    eq(ids, sorted(ids))


def t_exposure_open_close_reopen():
    "REQ-070 close/reopen"
    base()
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 1, 1)
    eq(exp_map(), [])
    scan("d1", [("libz", "1.1.0")], 2)
    e = exp_map()
    eq(len(e), 1)
    eq(e[0]["opened_day"], 2)
    eq(e[0]["fix_by"], 9)
    scan("d1", [("libz", "1.0.0")], 4)
    e = exp_map()
    eq(len(e), 1)
    eq(e[0]["opened_day"], 2)
    eq(e[0]["version"], "1.0.0")
    scan("d1", [("libz", "1.2.0")], 5)
    eq(exp_map(), [])
    scan("d1", [("libz", "1.1.0")], 8)
    e = exp_map()
    eq(e[0]["opened_day"], 8)
    eq(e[0]["fix_by"], 15)
    scan("d1", [], 9)
    eq(exp_map(), [])
    eq(scan("d1", [("libz", "1.1.0")], 9)[0], 200)
    eq(exp_map()[0]["opened_day"], 9)
    eq(len(exp_map(q="?deployment_id=d1")), 1)
    eq(exp_map(q="?deployment_id=d2"), [])


def t_exposure_publication_exploited_ranges():
    "REQ-070/071 publication, exploited, ranges"
    base()
    scan("d1", [("libz", "1.0.0")], 3)
    scan("d3", [("libz", "1.2.0"), ("libq", "1.0.0")], 3)
    advisory("A9", "libz", [rng(None, "1.1.0"), rng("1.2.0", None)], 50, 1, 6)
    ex = exp_map()
    eq(sorted((e["deployment_id"], e["opened_day"]) for e in ex), [("d1", 6), ("d3", 6)])
    eq(ex[0]["fix_by"], 6 + 90)
    check(all(e["exploited"] is False for e in ex))
    post("/advisories/A9/exploited", {"day": 8}, FEED)
    check(all(e["exploited"] is True for e in exp_map()))
    scan("d2", [("libz", "1.0.0")], 9)
    check(all(e["exploited"] for e in exp_map()))
    eq(len(exp_map()), 3)
    advisory("AQ", "libq", [rng("2.0.0", None)], 50, 1, 10)
    eq(len(exp_map()), 3)
    advisory("AX", "newpkg", [rng(None, None)], 10, 1, 11)
    release("newpkg", "1.0.0", 11)
    scan("d1", [("libz", "1.0.0"), ("newpkg", "1.0.0")], 12)
    check(any(e["advisory_id"] == "AX" for e in exp_map()))
    advisory("AB", "libz", [rng("1.1.0", "1.2.0")], 10, 1, 12)
    check("AB" not in [e["advisory_id"] for e in exp_map(q="?deployment_id=d3")])   # 1.2.0 == fixed -> outside
    check("AB" not in [e["advisory_id"] for e in exp_map(q="?deployment_id=d1")])   # 1.0.0 < introduced
    scan("d2", [("libz", "1.1.0")], 13)
    check("AB" in [e["advisory_id"] for e in exp_map(q="?deployment_id=d2")])       # introduced inclusive
    advisory("AN", "libz", [rng("1.9.0", "1.10.0")], 10, 1, 13)
    scan("d2", [("libz", "1.9.0")], 13)
    check("AN" in [e["advisory_id"] for e in exp_map(q="?deployment_id=d2")])
    scan("d2", [("libz", "1.10.0")], 13)
    check("AN" not in [e["advisory_id"] for e in exp_map(q="?deployment_id=d2")])


def t_overdue_and_summary():
    "REQ-071/090/091"
    base()
    advisory("A1", "libz", [rng(None, "1.2.0")], 90, 1, 0)   # fix_by = 4+7 = 11
    scan("d1", [("libz", "1.0.0")], 4)                        # crit 3
    eq(summary(), {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})
    release("libz", "5.0.0", 11)
    s = summary()
    eq(s["overdue"], 0)
    eq(s["risk"], 270)
    eq(exp_map()[0]["overdue"], False)
    release("libz", "5.0.1", 12)
    s = summary()
    eq(s["overdue"], 1)
    eq(s["risk"], 270 * 5)
    eq(exp_map()[0]["overdue"], True)
    post("/advisories/A1/exploited", {"day": 12}, FEED)
    s = summary()
    eq(s["exploited_open"], 1)
    eq(s["risk"], 270 * 50)
    post("/deployments/d1/changes", {"day": 13, "criticality": 5}, OPS)
    s = summary()
    eq(s["risk"], 5 * 90 * 50)
    eq(s["day"], 13)
    eq(exp_map()[0]["fix_by"], 11)
    advisory("A2", "libz", [rng(None, None)], 100, 1, 13)
    scan("d3", [("libz", "1.0.0")], 14)
    s = summary()
    eq(s["open_exposures"], 4)
    # d1/A1: 5*90*10*5=22500; d1/A2: 5*100=500 (fix_by 20); d3/A1 opened day 14: 2*90*10=1800 (not overdue); d3/A2: 2*100=200
    eq(s["risk"], 22500 + 500 + 1800 + 200)
    eq(s["overdue"], 1)
    eq(s["exploited_open"], 2)


def t_exposures_paging():
    "REQ-072"
    base()
    for i in range(7):
        advisory("A%d" % i, "libz", [rng(None, "1.2.0")], 10, 1, 0)
    for d in ("d1", "d2", "d3"):
        scan(d, [("libz", "1.0.0")], 1)
    full = exp_map(q="?limit=500")
    eq(len(full), 21)
    keys = [(e["deployment_id"], e["advisory_id"]) for e in full]
    eq(keys, sorted(keys))
    s, j = exposures(OPS, "?limit=5")
    eq(len(j["exposures"]), 5)
    eq(j["has_more"], True)
    s, j = exposures(OPS, "?limit=21")
    eq(len(j["exposures"]), 21)
    eq(j["has_more"], False)
    s, j = exposures(OPS, "?limit=20")
    eq(j["has_more"], True)
    s, j = exposures(OPS)
    eq(len(j["exposures"]), 21)
    eq(j["has_more"], False)
    got, after = [], None
    while True:
        q = "?limit=4" + ("&after=" + after if after else "")
        s, j = exposures(OPS, q)
        eq(s, 200)
        got += [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]]
        if not j["has_more"]:
            break
        l = j["exposures"][-1]
        after = l["deployment_id"] + "/" + l["advisory_id"]
    eq(got, keys)
    s, j = exposures(OPS, "?after=d1/A3x")
    eq((j["exposures"][0]["deployment_id"], j["exposures"][0]["advisory_id"]), ("d1", "A4"))
    s, j = exposures(OPS, "?after=d3/A6")
    eq(j, {"exposures": [], "has_more": False})
    s, j = exposures(OPS, "?after=a/a")
    eq(len(j["exposures"]), 21)
    s, j = exposures(OPS, "?after=zzz/zzz")
    eq(j["exposures"], [])
    s, j = exposures(OPS, "?deployment_id=d2&limit=3&after=d2/A1")
    eq([e["advisory_id"] for e in j["exposures"]], ["A2", "A3", "A4"])
    eq(j["has_more"], True)
    for q in ["?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=", "?limit=1.5", "?after=nodash", "?after=/", "?after=a/", "?after=/b", "?after=a/b/c", "?after=bad%20id/x"]:
        err(exposures(OPS, q), 422, "validation_failed")
    eq(exposures(OPS, "?limit=500")[0], 200)
    eq(exposures(OPS, "?limit=1")[0], 200)
    err(exposures(OPS, "?deployment_id=nope"), 404, "not_found")
    err(exposures(OPS, "?deployment_id=nope&limit=0"), 404, "not_found")
    mine = exp_map(T1, "?limit=500")
    eq(len(mine), 14)
    check(all(e["deployment_id"] in ("d1", "d2") for e in mine))
    eq(len(exp_map(T2)), 7)
    err(exposures(T1, "?deployment_id=d3"), 404, "not_found")
    eq(len(exp_map(T1, "?deployment_id=d1")), 7)
    s, j = exposures(T1, "?after=d2/A6")
    eq(j["exposures"], [])


def t_tokens():
    "REQ-030/031"
    base()
    s, j = post("/tokens", {"team_id": "t1", "token": "newteam1", "day": 12}, OPS)
    eq(s, 200)
    eq(j, {"token": {"team_id": "t1", "day": 12}})
    eq(get("/deployments/d1", T1)[0], 401)
    eq(get("/deployments/d1", "newteam1")[0], 200)
    for t in ["newteam1", T1, T2, OPS, FEED, SCAN]:
        err(post("/tokens", {"team_id": "t2", "token": t, "day": 12}, OPS), 409, "token_taken")
    err(post("/tokens", {"team_id": "nope", "token": "q1", "day": 12}, OPS), 404, "not_found")
    for b in [{"team_id": "t1", "day": 12}, {"team_id": "t1", "token": "", "day": 12}, {"team_id": "t1", "token": 5, "day": 12},
              {"team_id": "t1", "token": "x", "day": 12, "extra": 1}, {"token": "x", "day": 12},
              {"team_id": "t1", "feed": True, "token": "x", "day": 12}, {"team_id": "t1", "scanner": True, "token": "x", "day": 12},
              {"feed": True, "scanner": True, "token": "x", "day": 12}, {"team_id": "t1", "token": "x"}, {}]:
        err(post("/tokens", b, OPS), 422, "validation_failed")
    s, j = post("/tokens", {"feed": True, "token": "newfeed", "day": 13}, OPS)
    if s != 200:
        s, j = post("/tokens", {"role": "feed", "token": "newfeed", "day": 13}, OPS)
    eq(s, 200, j)
    eq(release("zz", "1.0.0", 13)[0], 401)
    eq(post("/releases", {"package": "zz", "version": "1.0.0", "day": 13}, "newfeed")[0], 201)
    s, j = post("/tokens", {"scanner": True, "token": "newscan", "day": 14}, OPS)
    if s != 200:
        s, j = post("/tokens", {"role": "scanner", "token": "newscan", "day": 14}, OPS)
    eq(s, 200, j)
    eq(scan("d1", [], 14)[0], 401)
    eq(post("/deployments/d1/scans", {"day": 14, "packages": []}, "newscan")[0], 200)
    err(post("/tokens", {"team_id": "t2", "token": "newfeed", "day": 14}, OPS), 409, "token_taken")
    err(post("/tokens", {"team_id": "t2", "token": "stale-1", "day": 1}, OPS), 409, "stale_time")
    post("/tokens", {"team_id": "t2", "token": "t2b", "day": 15}, OPS)
    post("/tokens", {"team_id": "t2", "token": "t2c", "day": 15}, OPS)
    eq(get("/deployments/d3", "t2b")[0], 401)
    eq(get("/deployments/d3", "t2c")[0], 200)
    err(post("/tokens", {"team_id": "t1", "token": "t2b", "day": 15}, OPS), 409, "token_taken")


def t_idempotency():
    "REQ-§12"
    base()
    k = key()
    b = {"package": "idp", "version": "1.0.0", "day": 5}
    r1 = call("POST", "/releases", b, FEED, k)
    eq(r1[0], 201)
    eq(call("POST", "/releases", b, FEED, k), r1)
    release("idp", "2.0.0", 20)
    eq(call("POST", "/releases", b, FEED, k), r1)   # recognised before stale_time
    err(call("POST", "/releases", dict(b, version="1.0.1"), FEED, k), 409, "idempotency_key_reuse")
    err(call("POST", "/advisories", {"advisory_id": "A", "package": "idp", "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 20}, FEED, k), 409, "idempotency_key_reuse")
    k2 = key()
    eq(call("POST", "/releases", {"package": "idp2", "version": "1.0.0", "day": 20}, FEED, k2)[0], 201)
    eq(call("POST", "/deployments/d1/scans", {"day": 20, "packages": []}, SCAN, k2)[0], 200)   # key scoped per caller
    k3 = key()
    r = call("POST", "/releases", {"package": "idp", "version": "4.0.0", "day": 1}, FEED, k3)
    eq(r[0], 409)
    eq(r[1]["error"]["code"], "stale_time")
    release("idp", "4.1.0", 30)
    eq(call("POST", "/releases", {"package": "idp", "version": "4.0.0", "day": 1}, FEED, k3), r)
    k4 = key()
    r = call("POST", "/releases", {"package": "idp", "version": "1.0.0", "day": 30}, FEED, k4)
    eq(r[1]["error"]["code"], "already_released")
    eq(call("POST", "/releases", {"package": "idp", "version": "1.0.0", "day": 30}, FEED, k4), r)
    k5 = key()
    err(call("POST", "/releases", {"package": "idp", "version": "bad", "day": 30}, FEED, k5), 422, "validation_failed")
    eq(call("POST", "/releases", {"package": "idp", "version": "5.0.0", "day": 30}, FEED, k5)[0], 201)
    k6 = key()
    r = call("POST", "/tokens", {"team_id": "t1", "token": "rot-a", "day": 31}, OPS, k6)
    eq(r[0], 200)
    eq(call("POST", "/tokens", {"team_id": "t1", "token": "rot-a", "day": 31}, OPS, k6), r)
    check("rot-a" not in json.dumps(r[1]))
    k7 = key()
    r = call("POST", "/releases", {"package": "idp", "version": "6.0.0", "day": 31}, FEED, k7)
    s, _ = post("/tokens", {"feed": True, "token": "feed-new-77", "day": 32}, OPS)
    if s != 200:
        s, _ = post("/tokens", {"role": "feed", "token": "feed-new-77", "day": 32}, OPS)
    eq(s, 200)
    eq(call("POST", "/releases", {"package": "idp", "version": "6.0.0", "day": 31}, "feed-new-77", k7), r)
    k8 = key()
    p = call("POST", "/plans", {"day": 40, "slots": 2}, OPS, k8)
    eq(p[0], 201)
    eq(call("POST", "/plans", {"day": 40, "slots": 2}, OPS, k8), p)
    err(call("POST", "/plans", {"day": 40, "slots": 3}, OPS, k8), 409, "idempotency_key_reuse")
    err(call("POST", "/plans", {"day": 40, "slots": 2}, OPS, key()), 409, "already_planned")
    k9 = key()
    err(call("POST", "/releases", {"package": "idp", "version": "7.0.0", "day": 40}, SCAN, k9), 403, "forbidden")
    eq(call("POST", "/releases", {"package": "idp", "version": "7.0.0", "day": 40}, "feed-new-77", k9)[0], 201)
    advisory_r = call("POST", "/advisories", {"advisory_id": "EX", "package": "idp", "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 40}, "feed-new-77", key())
    eq(advisory_r[0], 201)
    k10 = key()
    r = call("POST", "/advisories/EX/exploited", {"day": 41}, "feed-new-77", k10)
    eq(r[0], 200)
    eq(call("POST", "/advisories/EX/exploited", {"day": 41}, "feed-new-77", k10), r)
    k11 = key()
    r = call("POST", "/deployments/d1/scans", {"day": 41, "packages": [{"package": "idp", "version": "1.0.0"}]}, SCAN, k11)
    eq(r[0], 200)
    scan("d1", [], 42)
    eq(call("POST", "/deployments/d1/scans", {"day": 41, "packages": [{"package": "idp", "version": "1.0.0"}]}, SCAN, k11), r)
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"], [])


def snap():
    out = {"sum": summary(), "exp": exp_map(OPS, "?limit=500")}
    for d in ("d1", "d2", "d3"):
        out[d] = get("/deployments/" + d, OPS)[1]
    return out


def t_reset():
    "REQ-020"
    base()
    advisory("A1", "libz", [rng(None, None)], 5, 5, 0)
    release("libz", "9.0.0", 40)
    reset()
    eq(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    err(get("/advisories/A1", OPS), 404, "not_found")
    eq(release("libz", "1.0.0", 0)[0], 201)
    good = {"teams": [{"team_id": "t1", "token": T1}], "deployments": [], "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    dep = {"deployment_id": "d", "team_id": "t1", "criticality": 3, "windows": [0]}
    bads = [dict(good, teams=[{"team_id": "t1", "token": T1}, {"team_id": "t1", "token": "x"}]),
            dict(good, teams=[{"team_id": "t1", "token": T1}, {"team_id": "t9", "token": T1}]),
            dict(good, feed_token=OPS), dict(good, feed_token=T1), dict(good, ops_token=""), dict(good, scanner_token=5),
            dict(good, deployments=[dict(dep, team_id="zz")]), dict(good, deployments=[dict(dep, criticality=0)]),
            dict(good, deployments=[dict(dep, criticality=6)]), dict(good, deployments=[dict(dep, windows=[])]),
            dict(good, deployments=[dict(dep, windows=[0, 0])]), dict(good, deployments=[dict(dep, windows=[7])]),
            dict(good, deployments=[dict(dep, x=1)]), dict(good, deployments=[dep, dep]), dict(good, extra=1)]
    for b in bads:
        s, j = call("POST", "/_test/reset", b)
        eq(s, 422, b)
        eq(j["error"]["code"], "validation_failed")
    eq(call("POST", "/_test/reset", None, raw="[]")[0], 422)
    err(release("libz", "1.0.0", 0), 409, "already_released")   # state intact
    missing = dict(good)
    del missing["ops_token"]
    eq(call("POST", "/_test/reset", missing)[0], 422)


def t_export_import():
    "REQ-021"
    base()
    advisory("A1", "libz", [rng(None, "1.2.0")], 95, 1, 1)
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d3", [("libz", "1.1.0")], 3)
    post("/advisories/A1/exploited", {"day": 4}, FEED)
    post("/deployments/d2/changes", {"day": 5, "criticality": 1, "windows": [2, 3]}, OPS)
    post("/tokens", {"team_id": "t2", "token": "t2-new", "day": 6}, OPS)
    k = key()
    r = call("POST", "/plans", {"day": 7, "slots": 2}, OPS, k)
    kr = key()
    rr = call("POST", "/releases", {"package": "zz", "version": "1.0.0", "day": 8}, FEED, kr)
    k8 = key()
    r8 = call("POST", "/plans", {"day": 8, "slots": 1}, OPS, k8)
    eq(r8[0], 201)
    s0 = snap()
    s, doc = call("GET", "/_test/export")
    eq(s, 200)
    check(isinstance(doc, dict))
    reset()
    eq(summary()["day"], 0)
    s, j = call("POST", "/_test/import", doc, timeout=15)
    eq(s, 204, j)
    eq(snap(), s0)
    eq(call("POST", "/plans", {"day": 7, "slots": 2}, OPS, k), r)
    eq(call("POST", "/releases", {"package": "zz", "version": "1.0.0", "day": 8}, FEED, kr), rr)
    eq(get("/deployments/d3", T2)[0], 401)
    eq(get("/deployments/d3", "t2-new")[0], 200)
    err(post("/tokens", {"team_id": "t1", "token": T2, "day": 9}, OPS), 409, "token_taken")
    err(release("libz", "1.0.0", 9), 409, "already_released")
    eq(call("POST", "/plans", {"day": 8, "slots": 1}, OPS, k8), r8)
    err(post("/plans", {"day": 8, "slots": 1}, OPS), 409, "already_planned")
    err(post("/plans", {"day": 7, "slots": 1}, OPS), 409, "stale_time")
    err(post("/releases", {"package": "q", "version": "1.0.0", "day": 3}, FEED), 409, "stale_time")
    eq(get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 4)
    for bad in ["{}", "[]", '{"a":1}', '{"teams":[]}', '"x"', "{broken", ""]:
        eq(call("POST", "/_test/import", None, raw=bad)[0], 422, bad)
    eq(snap(), s0)
    s, doc2 = call("GET", "/_test/export")
    eq(s, 200)
    reset()
    eq(call("POST", "/_test/import", doc2, timeout=15)[0], 204)
    eq(snap(), s0)


def t_plan_basics():
    "REQ-080/081"
    base()
    advisory("A1", "libz", [rng(None, "1.2.0")], 80, 1, 0)
    scan("d1", [("libz", "1.0.0")], 1)
    scan("d2", [("libz", "1.0.0")], 1)
    s, j = post("/plans", {"day": 7, "slots": 0}, OPS)
    eq(s, 201)
    eq(j, {"plan": {"day": 7, "slots": 0, "upgrades": []}})
    s, j = post("/plans", {"day": 8, "slots": 5}, OPS)    # 8 mod 7 = 1 -> only d2
    eq(s, 201)
    ups = j["plan"]["upgrades"]
    eq(len(ups), 1)
    eq(ups[0]["deployment_id"], "d2")
    eq(ups[0]["package"], "libz")
    check(ups[0]["version"] in ["1.2.0", "1.9.0", "1.10.0"], ups)
    eq(set(j["plan"].keys()), {"day", "slots", "upgrades"})
    eq(set(ups[0].keys()), {"deployment_id", "package", "version"})
    eq(get("/deployments/d2", OPS)[1]["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])
    eq(len(exp_map()), 2)
    s, j = post("/plans", {"day": 9, "slots": 5}, OPS)   # day mod 7 = 2: nobody eligible (d3 runs nothing)
    eq(j["plan"]["upgrades"], [])
    for bad in [{"day": 10}, {"slots": 1}, {"day": 10, "slots": -1}, {"day": 10, "slots": 1001}, {"day": 10, "slots": 1.5}, {"day": 10, "slots": True}, {"day": 10, "slots": 1, "x": 1}]:
        err(post("/plans", bad, OPS), 422, "validation_failed")
    eq(post("/plans", {"day": 10, "slots": 1000}, OPS)[0], 201)


def plan_oracle(model, day, slots, ups):
    deps, rel, adv = model["deps"], model["rel"], model["adv"]

    def inr(v, r):
        return (r["introduced"] is None or vt(v) >= vt(r["introduced"])) and (r["fixed"] is None or vt(v) < vt(r["fixed"]))

    def inany(v, a):
        return any(inr(v, r) for r in adv[a][1])

    seen = set()
    for u in ups:
        d, p, v = u["deployment_id"], u["package"], u["version"]
        check((d, p) not in seen, "dup deployment/package")
        seen.add((d, p))
        check(day % 7 in deps[d][0], "window violated %s" % u)
        check(p in deps[d][1], "not running pkg %s" % u)
        check(v in rel.get(p, ()) and vt(v) > vt(deps[d][1][p]), "bad version %s" % u)
    check(len(ups) <= slots, "too many")
    if len(ups) < slots:
        for d, (w, run) in deps.items():
            if day % 7 not in w:
                continue
            for p, cur in run.items():
                if (d, p) in seen:
                    continue
                for a, (ap, _) in adv.items():
                    if ap != p or not inany(cur, a):
                        continue
                    for v in rel.get(p, ()):
                        if vt(v) > vt(cur) and not inany(v, a):
                            raise AssertionError("rule4: could close %s/%s via %s (plan %d<%d)" % (d, a, v, len(ups), slots))


def t_plan_rules_random():
    "REQ-081/082 brute force"
    rnd = random.Random(20240601)
    vers = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0", "1.10.0"]
    allv = sorted(vers, key=vt)
    for trial in range(40):
        deps = [{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": rnd.sample(range(7), rnd.randint(1, 4))}
                for i in range(rnd.randint(1, 6))]
        reset(deps)
        pk = ["p%d" % i for i in range(rnd.randint(1, 3))]
        rel = {}
        for p in pk:
            rel[p] = set(rnd.sample(vers, rnd.randint(2, 6)))
            for v in rel[p]:
                eq(release(p, v, 0)[0], 201)
        adv = {}
        for i in range(rnd.randint(1, 5)):
            p = rnd.choice(pk)
            ranges = []
            for _ in range(rnd.randint(1, 2)):
                a = rnd.choice(allv + [None])
                b = rnd.choice(allv + [None])
                if a and b and vt(a) >= vt(b):
                    a = None
                ranges.append(rng(a, b))
            eq(advisory("A%d" % i, p, ranges, rnd.randint(0, 100), 1, 1)[0], 201)
            adv["A%d" % i] = (p, ranges)
        run = {}
        for d in deps:
            sel = [(p, rnd.choice(sorted(rel[p], key=vt))) for p in pk if rnd.random() < 0.8]
            run[d["deployment_id"]] = {p: v for p, v in sel}
            eq(scan(d["deployment_id"], sel, 2)[0], 200)
        model = {"deps": {d["deployment_id"]: (d["windows"], run[d["deployment_id"]]) for d in deps}, "rel": rel, "adv": adv}
        day = 7 * rnd.randint(1, 3) + rnd.randint(0, 6)
        slots = rnd.choice([0, 1, 2, 3, 5, 50])
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        eq(s, 201, j)
        plan_oracle(model, day, slots, j["plan"]["upgrades"])
        post("/deployments/x0/changes", {"day": day + 1, "windows": [(day + 1) % 7]}, OPS)
        model["deps"]["x0"] = ([(day + 1) % 7], model["deps"]["x0"][1])
        s, j = post("/plans", {"day": day + 1, "slots": slots + 1}, OPS)
        eq(s, 201, j)
        plan_oracle(model, day + 1, slots + 1, j["plan"]["upgrades"])


def t_plan_slot_counts():
    "REQ-082 slot filling"
    base()
    for i in range(3):
        advisory("A%d" % i, "libz", [rng(None, "1.2.0")], 50 + i, 1, 0)
    advisory("Q", "libq", [rng(None, "2.0.0")], 10, 1, 0)
    for d in ("d1", "d3"):
        scan(d, [("libz", "1.0.0"), ("libq", "1.0.0")], 1)
    s, j = post("/plans", {"day": 7, "slots": 3}, OPS)
    eq(len(j["plan"]["upgrades"]), 3)
    s, j = post("/plans", {"day": 14, "slots": 4}, OPS)
    eq(len(j["plan"]["upgrades"]), 4)
    s, j = post("/plans", {"day": 21, "slots": 10}, OPS)
    eq(len(j["plan"]["upgrades"]), 4)


def pct(a, p):
    a = sorted(a)
    return a[min(len(a) - 1, int(len(a) * p / 100.0))]


def run_threads(fns):
    res = [None] * len(fns)
    lat = [0] * len(fns)

    def w(i):
        t0 = time.perf_counter()
        try:
            res[i] = fns[i]()
        except Exception as e:
            res[i] = ("EXC", repr(e))
        lat[i] = time.perf_counter() - t0
    ts = [threading.Thread(target=w, args=(i,)) for i in range(len(fns))]
    n0 = len(ALL_LAT)
    [t.start() for t in ts]
    [t.join() for t in ts]
    LAT.extend(ALL_LAT[n0:])   # per-request latencies observed under concurrent load
    return res


def t_concurrency():
    "REQ-005"
    base()
    r = run_threads([lambda: release("conc", "1.0.0", 0) for _ in range(50)])
    codes = sorted(x[0] for x in r)
    eq(codes.count(201), 1, codes)
    eq(codes.count(409), 49, codes)
    r = run_threads([lambda: post("/plans", {"day": 0, "slots": 3}, OPS) for _ in range(50)])
    codes = sorted(x[0] for x in r)
    eq(codes.count(201), 1, codes)
    eq(codes.count(409), 49, codes)
    check(all(x[1]["error"]["code"] == "already_planned" for x in r if x[0] == 409))
    k = key()
    r = run_threads([lambda: call("POST", "/releases", {"package": "conc2", "version": "1.0.0", "day": 0}, FEED, k) for _ in range(50)])
    check(all(x == r[0] for x in r), "same-key responses differ")
    eq(r[0][0], 201)
    advisory("CE", "conc", [rng(None, None)], 10, 1, 0)
    r = run_threads([lambda i=i: post("/advisories/CE/exploited", {"day": 1 + i % 5}, FEED) for i in range(50)])
    codes = sorted(x[0] for x in r)
    eq(codes.count(200), 1, codes)
    eq(codes.count(409), 49, codes)
    r = run_threads([lambda i=i: post("/tokens", {"team_id": "t%d" % (1 + i % 2), "token": "same-tok", "day": 10}, OPS) for i in range(50)])
    codes = sorted(x[0] for x in r)
    eq(codes.count(200), 1, codes)
    eq(codes.count(409), 49, codes)
    for i in range(50):
        eq(release("m%d" % (i % 5), "1.%d.0" % (i // 5), 11)[0], 201)
    fns = []
    for i in range(50):
        if i % 5 == 0:
            fns.append(lambda i=i: scan("d%d" % (1 + i % 3), [("m%d" % (i % 5), "1.%d.0" % (i // 5))], 12))
        elif i % 5 == 1:
            fns.append(lambda: get("/summary", OPS))
        elif i % 5 == 2:
            fns.append(lambda: exposures(OPS, "?limit=500"))
        elif i % 5 == 3:
            fns.append(lambda i=i: advisory("MX%d" % i, "m%d" % (i % 5), [rng(None, None)], 10, 1, 12))
        else:
            fns.append(lambda: get("/deployments/d1", OPS))
    r = run_threads(fns)
    bad = [x for x in r if x[0] not in (200, 201)]
    check(not bad, bad[:3])
    eq(summary()["day"], 12)


def t_latency_scale():
    "REQ-§2 volume"
    reset([{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(300)])
    pk = ["pk%02d" % i for i in range(100)]
    t0 = time.time()

    def rel_batch(lst):
        for p, v in lst:
            assert release(p, v, 0)[0] == 201
    items = [(p, "1.%d.0" % j) for p in pk for j in range(30)]
    res = run_threads([lambda c=items[i::10]: rel_batch(c) for i in range(10)])
    check(all(x is None for x in res), res[:2])
    rnd = random.Random(5)
    for i in range(600):
        a = rnd.randint(0, 28)
        eq(advisory("ADV%04d" % i, rnd.choice(pk), [rng("1.%d.0" % a, "1.%d.0" % (a + 2))], rnd.randint(0, 100), 5, 1)[0], 201)

    def scan_batch(ids):
        r2 = random.Random(ids[0])
        for i in ids:
            pp = r2.sample(pk, 30)
            assert scan("D%03d" % i, [(p, "1.%d.0" % r2.randint(0, 29)) for p in pp], 2)[0] == 200
    res = run_threads([lambda c=list(range(i, 300, 10)): scan_batch(c) for i in range(10)])
    check(all(x is None for x in res), res[:2])
    lat = []
    for _ in range(20):
        t = time.perf_counter(); eq(get("/summary", OPS)[0], 200); lat.append(time.perf_counter() - t)
        t = time.perf_counter(); eq(exposures(OPS, "?limit=500")[0], 200); lat.append(time.perf_counter() - t)
    s, j = post("/plans", {"day": 7, "slots": 1000}, OPS)
    eq(s, 201)
    dt = call.last_dt
    LAT.append(dt)
    LAT.extend(lat)
    run_threads([lambda: exposures(OPS, "?limit=500") for _ in range(50)])
    check(dt < 1.0, "plan took %.2fs" % dt)
    check(max(lat) < 1.0, "slow read %.3f" % max(lat))
    print("   scale: plan(1000 slots) %.3fs, %d upgrades, setup %.1fs, open=%d" % (dt, len(j["plan"]["upgrades"]), time.time() - t0, summary()["open_exposures"]))


def restart_hard():
    check(CONTAINER, "CONTAINER env not provided - persistence tests must run against the live container")
    r = sh("docker kill -s KILL %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    r = sh("docker start %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    check(wait_health(60), "no health after restart")


def t_persistence():
    "REQ-004"
    base()
    advisory("A1", "libz", [rng(None, "1.2.0")], 95, 7, 1)
    scan("d1", [("libz", "1.0.0")], 2)
    post("/advisories/A1/exploited", {"day": 3}, FEED)
    post("/deployments/d2/changes", {"day": 4, "criticality": 2}, OPS)
    k_plan = key()
    plan = call("POST", "/plans", {"day": 7, "slots": 3}, OPS, k_plan)
    k_tok = key()
    tok = call("POST", "/tokens", {"team_id": "t1", "token": "persist-t1", "day": 8}, OPS, k_tok)
    k_stale = key()
    st = call("POST", "/releases", {"package": "libz", "version": "8.0.0", "day": 1}, FEED, k_stale)
    k_ok = key()
    ok = call("POST", "/releases", {"package": "libz", "version": "8.1.0", "day": 9}, FEED, k_ok)
    err(post("/plans", {"day": 9, "slots": 2}, OPS), 201, "x") if False else None
    p9 = post("/plans", {"day": 9, "slots": 2}, OPS)
    eq(p9[0], 201)
    s0 = snap()
    restart_hard()
    eq(snap(), s0)
    eq(call("POST", "/plans", {"day": 7, "slots": 3}, OPS, k_plan), plan)
    eq(call("POST", "/tokens", {"team_id": "t1", "token": "persist-t1", "day": 8}, OPS, k_tok), tok)
    eq(call("POST", "/releases", {"package": "libz", "version": "8.0.0", "day": 1}, FEED, k_stale), st)
    eq(call("POST", "/releases", {"package": "libz", "version": "8.1.0", "day": 9}, FEED, k_ok), ok)
    eq(get("/deployments/d1", T1)[0], 401)
    eq(get("/deployments/d1", "persist-t1")[0], 200)
    err(post("/tokens", {"team_id": "t2", "token": T1, "day": 9}, OPS), 409, "token_taken")
    err(release("libz", "1.0.0", 9), 409, "already_released")
    err(post("/plans", {"day": 9, "slots": 3}, OPS), 409, "already_planned")
    err(post("/plans", {"day": 7, "slots": 3}, OPS), 409, "stale_time")
    err(release("libz", "0.0.1", 2), 409, "stale_time")
    eq(get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 3)
    eq(exp_map()[0]["opened_day"], 2)
    eq(release("libz", "8.2.0", 10)[0], 201)
    restart_hard()
    err(release("libz", "8.2.0", 10), 409, "already_released")
    eq(summary()["day"], 10)


def t_persistence_under_load():
    "REQ-004/005 kill under load"
    check(CONTAINER, "CONTAINER required")
    base()
    acked = []
    lock = threading.Lock()
    stop = threading.Event()

    def w(n):
        i = 0
        while not stop.is_set():
            i += 1
            k = key()
            b = {"package": "ld%d" % n, "version": "1.%d.0" % i, "day": 1}
            try:
                r = call("POST", "/releases", b, FEED, k, timeout=3)
            except Exception:
                continue
            if r[0] == 201:
                with lock:
                    acked.append((k, b, r))
    ts = [threading.Thread(target=w, args=(n,)) for n in range(8)]
    [t.start() for t in ts]
    time.sleep(1.5)
    sh("docker kill -s KILL %s" % CONTAINER)
    stop.set()
    [t.join() for t in ts]
    r = sh("docker start %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    check(wait_health(60), "no health")
    check(len(acked) > 0, "no acked writes")
    for k, b, r in acked:
        rr = call("POST", "/releases", b, FEED, k)
        if rr != r:
            raise AssertionError("acked response lost/changed after kill: %s -> %s" % (r, rr))
    print("   acked-before-kill releases verified after kill -9: %d" % len(acked))


ORDER = ["t_health", "t_auth_matrix", "t_validation_releases", "t_idempotency_header_validation", "t_check_order", "t_release_dup", "t_advisories",
         "t_scans", "t_changes", "t_fixby_thresholds", "t_exposure_open_close_reopen", "t_exposure_publication_exploited_ranges",
         "t_overdue_and_summary", "t_exposures_paging", "t_tokens", "t_idempotency", "t_reset", "t_export_import", "t_plan_basics",
         "t_plan_rules_random", "t_plan_slot_counts", "t_concurrency", "t_latency_scale", "t_persistence", "t_persistence_under_load"]

if __name__ == "__main__":
    flt = sys.argv[sys.argv.index("-k") + 1] if "-k" in sys.argv else ""
    fails = 0
    n = 0
    check(wait_health(60), "service not healthy within 60s")
    for name in ORDER:
        if flt not in name:
            continue
        fn = globals()[name]
        n += 1
        try:
            fn()
            print("PASS %-44s [%s]" % (name, fn.__doc__))
        except Exception as e:
            fails += 1
            tb = traceback.extract_tb(sys.exc_info()[2])[-1]
            print("FAIL %-44s [%s] line %d: %s" % (name, fn.__doc__, tb.lineno, str(e)[:300]))
    if ALL_LAT:
        print("LATENCY all-requests n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(ALL_LAT), pct(ALL_LAT, 50) * 1000, pct(ALL_LAT, 99) * 1000, max(ALL_LAT) * 1000))
    if LAT:
        print("LATENCY concurrent n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(LAT), pct(LAT, 50) * 1000, pct(LAT, 99) * 1000, max(LAT) * 1000))
    print("RESULT %d/%d passed" % (n - fails, n))
    sys.exit(1 if fails else 0)

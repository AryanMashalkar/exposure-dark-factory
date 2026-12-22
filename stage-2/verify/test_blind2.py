"""Blind black-box suite for Exposure stage 2 (HTTP only; written from the spec before reading any implementation).
Run: TARGET=host:port CONTAINER=name python3 test_blind2.py [-k substr]
Stage-1 regression: NORM=1 python3 regress1.py (copy of the frozen-stage-1 verifier suite)."""
import sys, os, json, random, threading, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vlib import *
import vorder as vo

LAT = []
SOFT = []


def check(c, msg="assert"):
    if not c:
        raise AssertionError(msg)


def eq(a, b, msg=""):
    if a != b:
        raise AssertionError("%s expected %r got %r" % (msg, b, a))


def err(s_j, status, code):
    s, j = s_j
    eq(s, status, "status %s" % (j,))
    eq(j["error"]["code"], code)
    check(set(j.keys()) == {"error"} and set(j["error"].keys()) == {"code", "message"}, "error shape")


def exp_list(token=OPS, q="?limit=500"):
    s, j = exposures(token, q)
    eq(s, 200, j)
    return j["exposures"]


def canon(eco, s):
    p = vo.parse(eco, s)
    if eco == "plain":
        return p
    if eco == "wren":
        return (p[0], p[1], p[2], None if p[3] is None else tuple(p[3]))
    if eco == "heron":
        rel = list(p[1])
        while len(rel) > 1 and rel[-1] == 0:
            rel.pop()
        return (p[0], tuple(rel), p[2], p[3])

    def st(r):
        r = list(r)
        while r and r[-1] == ("", 0):
            r.pop()
        return tuple(r)
    return (p[0], st(p[1]), st(p[2]))


# ====================================================== ecosystems: shape & validation
def t2_ecosystem_shapes():
    "REQ-ecosystem shapes"
    reset()
    s, j = release("libz", "1.0.0", 0)
    eq((s, j), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}))
    s, j = release("libz", "2.0", 1, "heron")
    eq((s, j), (201, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}}))
    eq(release("libz", "1.0.0", 1, "plain")[0], 409)       # explicit plain == default
    s, j = advisory("A1", "libz", [rng("1.0", "2.0")], 75, 120, 3, "heron")
    eq(s, 201)
    eq(j, {"advisory": {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [rng("1.0", "2.0")], "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None}})
    s, j = advisory("A0", "libz", [rng("1.0.0", "2.0.0")], 75, 120, 3)
    eq(j["advisory"]["ecosystem"], "plain")
    eq(get("/advisories/A1", OPS)[1]["advisory"]["ecosystem"], "heron")
    # invalid ecosystem values everywhere
    for bad in [None, "Plain", "PLAIN", "", "foo", 5, True, ["plain"], {"a": 1}, "heron "]:
        err(post("/releases", {"package": "libz", "version": "1.0.0", "day": 5, "ecosystem": bad}, FEED), 422, "validation_failed")
        err(post("/advisories", {"advisory_id": "Z", "package": "libz", "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 5, "ecosystem": bad}, FEED), 422, "validation_failed")
        err(post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0", "ecosystem": bad}]}, SCAN), 422, "validation_failed")
        err(post("/yanks", {"package": "libz", "version": "1.0.0", "day": 5, "ecosystem": bad}, FEED), 422, "validation_failed")
    for bad in ["foo", "Wren", "PLAIN", "plain,wren", "plain%20"]:
        err(exposures(OPS, "?ecosystem=" + bad), 422, "validation_failed")
    for e in vo.ECOS:
        eq(exposures(OPS, "?ecosystem=" + e)[0], 200)
    # scan shape + ordering by ecosystem name then package name
    for e, v in [("crane", "1.2"), ("wren", "1.0.0"), ("heron", "1.9")]:
        eq(release("libz", v, 3, e)[0], 201)
    eq(release("aaa", "1.0.0", 3)[0], 201)
    eq(release("zzz", "1.0.0", 3, "crane")[0], 201)
    s, j = scan("d1", [("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"), ("crane", "zzz", "1.0.0"), ("heron", "libz", "1.9"), ("aaa", "1.0.0"), ("crane", "libz", "1.2")], 6)
    eq(s, 200, j)
    eq(j["deployment"]["packages"], [
        {"ecosystem": "crane", "package": "libz", "version": "1.2"}, {"ecosystem": "crane", "package": "zzz", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "libz", "version": "1.9"}, {"ecosystem": "plain", "package": "aaa", "version": "1.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
    # same package listed twice -> 422 (also when texts differ); same name in two ecosystems fine
    err(scan("d1", [("heron", "libz", "1.9"), ("heron", "libz", "1.9")], 7), 422, "validation_failed")
    err(scan("d1", [("libz", "1.0.0"), ("plain", "libz", "1.0.0")], 7), 422, "validation_failed")
    # unreleased in that ecosystem
    err(scan("d1", [("wren", "libz", "9.9.9")], 7), 409, "unknown_release")
    err(scan("d1", [("crane", "aaa", "1.0.0")], 7), 409, "unknown_release")


def t2_ecosystem_independence():
    "REQ-ecosystem independence"
    reset()
    for e in vo.ECOS:
        eq(release("libz", "1.0.0" if e in ("plain", "wren") else "1.0", 0, e)[0], 201)
    # advisory only on wren libz
    eq(advisory("AW", "libz", [rng(None, None)], 80, 1, 1, "wren")[0], 201)
    eq(scan("d1", [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 2)[0], 200)
    eq(exp_list(), [])
    eq(scan("d2", [("wren", "libz", "1.0.0")], 2)[0], 200)
    ex = exp_list()
    eq([(e["deployment_id"], e["ecosystem"], e["package"]) for e in ex], [("d2", "wren", "libz")])
    eq(ex[0], {"deployment_id": "d2", "advisory_id": "AW", "ecosystem": "wren", "package": "libz", "version": "1.0.0", "opened_day": 2, "fix_by": 32, "exploited": False, "overdue": False})
    # advisory in plain doesn't touch wren / same advisory package different eco
    eq(advisory("AP", "libz", [rng(None, None)], 10, 1, 3)[0], 201)
    eq(sorted((e["deployment_id"], e["ecosystem"]) for e in exp_list()), [("d1", "plain"), ("d2", "wren")])
    # a deployment may run both
    eq(scan("d3", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 4)[0], 200)
    eq(sorted((e["deployment_id"], e["ecosystem"], e["advisory_id"]) for e in exp_list(q="?deployment_id=d3")), [("d3", "plain", "AP"), ("d3", "wren", "AW")])
    # ecosystem filter + cursor
    for e in ("wren", "plain"):
        ex = exp_list(q="?ecosystem=" + e)
        check(ex and all(x["ecosystem"] == e for x in ex))
    eq(exp_list(q="?ecosystem=heron"), [])
    s, j = exposures(OPS, "?ecosystem=wren&limit=1")
    eq((len(j["exposures"]), j["has_more"]), (1, True))
    a = j["exposures"][0]
    s, j2 = exposures(OPS, "?ecosystem=wren&limit=5&after=%s/%s" % (a["deployment_id"], a["advisory_id"]))
    eq(len(j2["exposures"]), 1)
    eq(j2["has_more"], False)
    check(j2["exposures"][0]["deployment_id"] == "d3")
    # exposure ids ordered by deployment, advisory; summary counts both
    eq(summary()["open_exposures"], 4)
    # plan upgrade names ecosystem
    eq(release("libz", "2.0.0", 5, "wren")[0], 201)
    s, j = post("/plans", {"day": 6, "slots": 5}, OPS)
    eq(s, 201)
    for u in j["plan"]["upgrades"]:
        eq(set(u), {"deployment_id", "ecosystem", "package", "version"})


# ====================================================== versions
def t2_version_grammar():
    "REQ-versions grammar"
    for eco in vo.ECOS:
        reset()
        for i, v in enumerate(vo.VALID[eco]):
            s, j = release("p%d" % i, v, 0, eco)
            eq(s, 201, "%s valid %r -> %s" % (eco, v, j))
            eq(j["release"]["version"], v)
        for v in vo.INVALID[eco]:
            err(release("pbad", v, 0, eco), 422, "validation_failed")
            err(advisory("AX", "pbad", [rng(v, None)], 1, 1, 0, eco), 422, "validation_failed")
            err(advisory("AX", "pbad", [rng(None, v)], 1, 1, 0, eco), 422, "validation_failed")
            err(scan("d1", [(eco, "p0", v)], 0), 422, "validation_failed")
            err(yank("p0", v, 0, eco), 422, "validation_failed")
        # valid scan of a released valid version
        eq(scan("d1", [(eco, "p0", vo.VALID[eco][0])], 0)[0], 200)
    # cross-ecosystem texts are invalid
    reset()
    err(release("x", "1.0", 0, "plain"), 422, "validation_failed")
    err(release("x", "1.0.0-rc.1", 0, "plain"), 422, "validation_failed")
    err(release("x", "2.0", 0, "wren"), 422, "validation_failed")
    err(release("x", "1!0.3", 0, "wren"), 422, "validation_failed")
    err(release("x", "1.2-3", 0, "heron"), 422, "validation_failed")
    err(release("x", "1.2.0-rc.1", 0, "crane"), 422, "validation_failed") if False else None
    err(advisory("AX", "x", [rng("1.0", None)], 1, 1, 0, "plain"), 422, "validation_failed")
    # range: both versions, introduced must be older than fixed (strict under equivalence), nulls ok
    for eco, a, b in [("plain", "1.0.0", "1.0.0"), ("heron", "1.0", "1.0.0"), ("heron", "1!0.1", "1.0"), ("wren", "1.0.0+a", "1.0.0+b"),
                      ("crane", "1.0", "1.0-0"), ("crane", "1.01", "1.1"), ("wren", "1.0.0", "1.0.0-rc.1"), ("heron", "1.0.post1", "1.0")]:
        err(advisory("AR", "x", [rng(a, b)], 1, 1, 0, eco), 422, "validation_failed")
    for eco, a, b in [("heron", "1.0", "1.0.post1"), ("wren", "1.0.0-rc.1", "1.0.0"), ("crane", "1.0~rc1", "1.0"), ("plain", "1.0.0", "1.0.1")]:
        eq(advisory("AR%s" % eco, "x", [rng(a, b)], 1, 1, 0, eco)[0], 201)
    eq(advisory("ANULL", "x", [rng(None, None)], 1, 1, 0, "crane")[0], 201)
    # 64-char boundary
    reset()
    ok = {"wren": "1.0.0-" + "a" * 58, "crane": "1" + "a" * 63, "heron": "9" + ".0" * 0}
    eq(len(ok["wren"]), 64)
    eq(len(ok["crane"]), 64)
    eq(release("big", ok["wren"], 0, "wren")[0], 201)
    eq(release("big", ok["crane"], 0, "crane")[0], 201)
    err(release("big", ok["wren"] + "a", 0, "wren"), 422, "validation_failed")
    err(release("big", ok["crane"] + "a", 0, "crane"), 422, "validation_failed")
    err(release("big", "1.0.0+" + "b" * 58, 0, "wren"), 422, "validation_failed") if False else None
    err(release("big", "1.0.0-a+" + "b" * 60, 0, "wren"), 422, "validation_failed")
    long_heron = "999999999!999999999.999999999.999999999.999999999.999999999.post999999999"
    check(len(long_heron) > 64 and vo.PARSE["heron"](long_heron) is not None)
    err(release("big", long_heron, 0, "heron"), 422, "validation_failed")
    h64 = "999999999!999999999.999999999.999999999.999999999.999999999a999999"[:64]
    if vo.valid("heron", h64) and len(h64) == 64:
        eq(release("big", h64, 0, "heron")[0], 201)
    err(advisory("AL", "big", [rng(None, ok["wren"] + "a")], 1, 1, 0, "wren"), 422, "validation_failed")
    err(scan("d1", [("crane", "big", ok["crane"] + "a")], 0), 422, "validation_failed")


def t2_orderings():
    "REQ-versions ordering (4 ecosystems, pair matrices via exposures)"
    vo.selftest()
    bad = []
    for eco in vo.ECOS:
        reset()
        vs = vo.MATRIX[eco]
        for v in vs:
            s, _ = release("pk", v, 0, eco)
            check(s in (201, 409), (eco, v, s))
        for i, v in enumerate(vs):
            eq(advisory("L%d" % i, "pk", [rng(None, v)], 40, 1, 0, eco)[0], 201)
            eq(advisory("G%d" % i, "pk", [rng(v, None)], 40, 1, 0, eco)[0], 201)
        for x in vs:
            eq(scan("d1", [(eco, "pk", x)], 0)[0], 200)
            got = {e["advisory_id"] for e in exp_list(OPS, "?deployment_id=d1&limit=500")}
            for i, y in enumerate(vs):
                c = vo.cmp(eco, x, y)
                if ("L%d" % i in got) != (c < 0):
                    bad.append("%s: %r vs fixed %r expected inside=%s" % (eco, x, y, c < 0))
                if ("G%d" % i in got) != (c >= 0):
                    bad.append("%s: %r vs introduced %r expected inside=%s" % (eco, x, y, c >= 0))
        if bad:
            break
    check(not bad, "ordering mismatches (%d): %s" % (len(bad), "; ".join(bad[:6])))


def t2_equivalence():
    "REQ-same-version rules"
    reset()
    eq(release("lib", "1.0", 0, "heron")[0], 201)
    for t in ["1.0.0", "1.0.0.0", "0!1.0", "0!1.0.0"]:
        err(release("lib", t, 0, "heron"), 409, "already_released")
    eq(release("lib", "1!1.0", 0, "heron")[0], 201)
    eq(release("c", "1.0", 0, "crane")[0], 201)
    for t in ["1.0-0", "0:1.0", "0:1.0-0", "1.00"]:
        err(release("c", t, 0, "crane"), 409, "already_released")
    eq(release("c", "1.0.0", 0, "crane")[0], 201)       # not the same: 1.0 < 1.0.0
    eq(release("w", "1.0.0+a", 0, "wren")[0], 201)
    err(release("w", "1.0.0+b", 0, "wren"), 409, "already_released")
    err(release("w", "1.0.0", 0, "wren"), 409, "already_released")
    eq(release("w", "1.0.0-rc.1", 0, "wren")[0], 201)
    # a scan reports a released version by any equivalent text; text kept as written
    eq(advisory("A1", "lib", [rng(None, "2.0")], 70, 1, 0, "heron")[0], 201) if False else None
    eq(release("lib", "2.0", 0, "heron")[0], 201)
    eq(advisory("A1", "lib", [rng(None, "2.0")], 70, 1, 0, "heron")[0], 201)
    s, j = scan("d1", [("heron", "lib", "1.0.0")], 3)
    eq(s, 200, j)
    eq(j["deployment"]["packages"], [{"ecosystem": "heron", "package": "lib", "version": "1.0.0"}])
    e = exp_list()
    eq((len(e), e[0]["version"], e[0]["opened_day"], e[0]["fix_by"]), (1, "1.0.0", 3, 33))
    # rescan with different text of the same version: text updated, exposure kept (not reopened)
    eq(scan("d1", [("heron", "lib", "0!1.0")], 5)[0], 200)
    e = exp_list()
    eq((len(e), e[0]["version"], e[0]["opened_day"], e[0]["fix_by"]), (1, "0!1.0", 3, 33))
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"][0]["version"], "0!1.0")
    # unreleased version equivalent to none -> unknown_release
    err(scan("d1", [("heron", "lib", "1.0.1")], 6), 409, "unknown_release")
    # yank by equivalent text names the release as released
    s, j = yank("lib", "1.0.0", 7, "heron")
    eq((s, j), (200, {"yank": {"ecosystem": "heron", "package": "lib", "version": "1.0", "day": 7}}))
    err(yank("lib", "1.0", 8, "heron"), 409, "already_yanked")
    err(yank("lib", "0!1.0.0.0", 8, "heron"), 409, "already_yanked")
    err(yank("lib", "7.7", 8, "heron"), 409, "unknown_release")
    err(yank("lib", "1.0", 8, "crane"), 409, "unknown_release")
    # yanked is still released
    err(release("lib", "1.0.0", 8, "heron"), 409, "already_released")
    # a scan may still report a yanked release
    eq(scan("d1", [("heron", "lib", "1.0")], 8)[0], 200)
    # upgrade in a plan is written as released
    reset()
    eq(release("lib", "1.0", 0, "heron")[0], 201)
    eq(release("lib", "2.0.post1", 0, "heron")[0], 201)
    eq(advisory("A1", "lib", [rng(None, "2.0")], 70, 1, 0, "heron")[0], 201)
    eq(scan("d1", [("heron", "lib", "1.0.0")], 1)[0], 200)
    s, j = post("/plans", {"day": 7, "slots": 3}, OPS)
    eq(j["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "heron", "package": "lib", "version": "2.0.post1"}])


# ====================================================== plans: slots
def plan_check(model, day, slots, ups):
    """Independent rule 3/4 checker with shared slots, freezes, yanks. Returns used slots."""
    deps, rel, adv, yanked, frozen = model["deps"], model["rel"], model["adv"], model["yanked"], model["frozen"]

    def inr(eco, v, r):
        return (r["introduced"] is None or vo.cmp(eco, v, r["introduced"]) >= 0) and (r["fixed"] is None or vo.cmp(eco, v, r["fixed"]) < 0)

    def holds(eco, v, a):
        return any(inr(eco, v, r) for r in a[2])

    def isyank(eco, pkg, v):
        return any(e == eco and p == pkg and vo.cmp(eco, v, y) == 0 for (e, p, y) in yanked)

    def is_frozen(d):
        return any(f <= day <= u for (f, u) in frozen.get(d, []))
    seen, groups = set(), set()
    for u in ups:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        k = (d, eco, p)
        check(k not in seen, "dup upgrade %s" % (k,))
        seen.add(k)
        check(day % 7 in deps[d][0], "window violated %s" % u)
        check(not is_frozen(d), "frozen deployment upgraded %s" % u)
        check((eco, p) in deps[d][1], "package not run %s" % u)
        check(v in rel.get((eco, p), []), "version not released as written %s" % u)
        check(not isyank(eco, p, v), "yanked version %s" % u)
        check(vo.cmp(eco, v, deps[d][1][(eco, p)]) > 0, "not newer %s" % u)
        groups.add((eco, p, canon(eco, v)) if eco != "plain" else ("plain", d, p, v))
    used = len(groups)
    check(used <= slots, "slots exceeded: %d > %d" % (used, slots))
    if used < slots:
        for d, (w, run) in deps.items():
            if day % 7 not in w or is_frozen(d):
                continue
            for (eco, p), cur in run.items():
                if (d, eco, p) in seen:
                    continue
                exps = [a for a in adv if a[0] == eco and a[1] == p and holds(eco, cur, a)]
                if not exps:
                    continue
                for v in rel.get((eco, p), []):
                    if vo.cmp(eco, v, cur) > 0 and not isyank(eco, p, v) and any(not holds(eco, v, a) for a in exps):
                        raise AssertionError("rule4: %s/%s %s could be upgraded to %s but plan uses %d<%d slots" % (d, eco, p, v, used, slots))
    return used


def t2_plan_shared_slots():
    "REQ-plans shared slots"
    deps = [{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": 3, "windows": list(range(7))} for i in range(1, 8)]
    reset(deps)
    for e, v0, v1 in [("heron", "1.0", "2.0"), ("crane", "1.0", "2.0"), ("wren", "1.0.0", "2.0.0"), ("plain", "1.0.0", "2.0.0")]:
        eq(release("libz", v0, 0, e)[0], 201)
        eq(release("libz", v1, 0, e)[0], 201)
        eq(advisory("A-" + e, "libz", [rng(None, v1)], 60, 1, 0, e)[0], 201)
    plan_deps = {"x1": ("heron", "1.0"), "x2": ("heron", "1.0"), "x3": ("heron", "1.0.0"), "x4": ("crane", "1.0"), "x5": ("wren", "1.0.0"), "x6": ("plain", "1.0.0"), "x7": ("plain", "1.0.0")}
    run = {}
    for d, (e, v) in plan_deps.items():
        eq(scan(d, [(e, "libz", v)], 1)[0], 200)
        run[(d)] = {(e, "libz"): v}
    adv = [(e, "libz", [rng(None, v1)]) for e, v1 in [("heron", "2.0"), ("crane", "2.0"), ("wren", "2.0.0"), ("plain", "2.0.0")]]
    model = {"deps": {d: (set(range(7)), run[d]) for d in run}, "adv": adv, "yanked": set(), "frozen": {},
             "rel": {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0", "2.0"], ("wren", "libz"): ["1.0.0", "2.0.0"], ("plain", "libz"): ["1.0.0", "2.0.0"]}}
    day = 7
    for slots in [0, 1, 2, 3, 4, 5, 6, 7, 20]:
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        eq(s, 201, j)
        ups = j["plan"]["upgrades"]
        used = plan_check(model, day, slots, ups)
        if slots == 0:
            eq(ups, [])
        if slots >= 1:
            check(used == min(slots, 5), "slots=%d used=%d (5 groups available: heron, crane, wren, plain x2)" % (slots, used))
        if slots == 3:
            groups = {(u["ecosystem"], u["package"]) for u in ups}
            SOFT.append("slots=3 upgrades=%d (free riders: heron x3 should share)" % len(ups))
        if slots >= 6:
            eq(len(ups), 7)   # every deployment/package upgraded once: heron x3 share one slot
        day += 1
    # a plain upgrade costs its own slot: 2 plain deployments, slots=1 -> at most 1 plain upgrade
    reset(deps)
    eq(release("p", "1.0.0", 0)[0], 201)
    eq(release("p", "2.0.0", 0)[0], 201)
    eq(advisory("AP", "p", [rng(None, "2.0.0")], 60, 1, 0)[0], 201)
    for d in ("x1", "x2"):
        eq(scan(d, [("p", "1.0.0")], 1)[0], 200)
    s, j = post("/plans", {"day": 7, "slots": 1}, OPS)
    eq(len(j["plan"]["upgrades"]), 1)
    # shared slot on same (package, version) across deployments
    reset(deps)
    eq(release("h", "1.0", 0, "heron")[0], 201)
    eq(release("h", "2.0", 0, "heron")[0], 201)
    eq(advisory("AH", "h", [rng(None, "2.0")], 60, 1, 0, "heron")[0], 201)
    for d in ("x1", "x2", "x3"):
        eq(scan(d, [("heron", "h", "1.0")], 1)[0], 200)
    s, j = post("/plans", {"day": 7, "slots": 1}, OPS)
    n = len(j["plan"]["upgrades"])
    check(1 <= n <= 3)
    SOFT.append("heron shared slot slots=1: %d of 3 free riders planned" % n)


def t2_plan_random_oracle():
    "REQ-081/082 slot-aware brute force"
    rnd = random.Random(777)
    pools = {"plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "1.10.0"],
             "wren": ["1.0.0-rc.1", "1.0.0", "1.1.0", "1.2.0-beta", "2.0.0+b", "1.0.0-1", "1.0.0-alpha"],
             "heron": ["1.0", "1.0.post1", "1.1rc1", "1.1", "2.0", "1!0.1", "1.1.0", "1.1.dev0"],
             "crane": ["1.0~rc1", "1.0", "1.0-1", "1.1", "1.1+dfsg", "2:0.1", "1.0.0", "1.01"]}
    bad_trials = 0
    for trial in range(45):
        deps = [{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": rnd.sample(range(7), rnd.randint(2, 5))} for i in range(rnd.randint(2, 7))]
        reset(deps)
        pkgs = []
        for _ in range(rnd.randint(1, 4)):
            pkgs.append((rnd.choice(vo.ECOS), rnd.choice(["pa", "pb"])))
        pkgs = sorted(set(pkgs))
        rel = {}
        for (e, p) in pkgs:
            for v in rnd.sample(pools[e], rnd.randint(2, len(pools[e]))):
                s, _ = release(p, v, 0, e)
                if s == 201:
                    rel.setdefault((e, p), []).append(v)
                else:
                    eq(s, 409)
        adv = []
        for i in range(rnd.randint(1, 6)):
            e, p = rnd.choice(pkgs)
            vs = rel[(e, p)]
            ranges = []
            for _ in range(rnd.randint(1, 2)):
                a = rnd.choice(vs + [None])
                b = rnd.choice(vs + [None])
                if a and b and vo.cmp(e, a, b) >= 0:
                    a = None
                ranges.append(rng(a, b))
            eq(advisory("A%d" % i, p, ranges, rnd.randint(0, 100), 1, 1, e)[0], 201)
            adv.append((e, p, ranges))
        run = {}
        for d in deps:
            sel = []
            for (e, p) in pkgs:
                if rnd.random() < 0.8:
                    sel.append((e, p, rnd.choice(rel[(e, p)])))
            run[d["deployment_id"]] = {(e, p): v for e, p, v in sel}
            eq(scan(d["deployment_id"], sel, 2)[0], 200)
        yanked = set()
        for (e, p), vs in rel.items():
            if rnd.random() < 0.4 and len(vs) > 1:
                v = rnd.choice(vs)
                eq(yank(p, v, 3, e)[0], 200)
                yanked.add((e, p, v))
        frozen = {}
        dayb = 7 * rnd.randint(1, 3)
        for d in deps:
            if rnd.random() < 0.4:
                f = dayb + rnd.randint(0, 5)
                u = f + rnd.randint(0, 3)
                eq(freeze(d["deployment_id"], f, u, 4)[0], 201)
                frozen.setdefault(d["deployment_id"], []).append((f, u))
        model = {"deps": {d["deployment_id"]: (set(d["windows"]), run[d["deployment_id"]]) for d in deps}, "adv": adv, "yanked": yanked, "frozen": frozen, "rel": rel}
        for k in range(3):
            day = dayb + k * 2 + rnd.randint(0, 1)
            slots = rnd.choice([0, 1, 2, 3, 5, 50])
            s, j = post("/plans", {"day": day, "slots": slots}, OPS)
            if s == 409:      # same day twice
                continue
            eq(s, 201, j)
            plan_check(model, day, slots, j["plan"]["upgrades"])
            dayb = max(dayb, day)


# ====================================================== yanks & freezes
def t2_yanks():
    "REQ-yanks"
    reset()
    for v in ["1.0.0", "2.0.0", "3.0.0"]:
        eq(release("libz", v, 0)[0], 201)
    eq(advisory("A1", "libz", [rng(None, "2.0.0")], 80, 1, 0)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 1)[0], 200)
    s, j = yank("libz", "2.0.0", 2)
    eq((s, j), (200, {"yank": {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 2}}))
    # auth
    for t in (OPS, SCAN, T1):
        err(yank("libz", "3.0.0", 2, token=t), 403, "forbidden")
    err(call("POST", "/yanks", {"package": "libz", "version": "3.0.0", "day": 2}, None, key()), 401, "unauthenticated")
    err(call("POST", "/yanks", {"package": "libz", "version": "3.0.0", "day": 2}, FEED, None), 422, "validation_failed")
    err(yank("libz", "2.0.0", 3), 409, "already_yanked")
    err(yank("libz", "9.0.0", 3), 409, "unknown_release")
    err(yank("nope", "1.0.0", 3), 409, "unknown_release")
    for b in [{"package": "libz", "day": 3}, {"version": "3.0.0", "day": 3}, {"package": "libz", "version": "3.0.0"},
              {"package": "libz", "version": "x", "day": 3}, {"package": "libz", "version": "3.0.0", "day": -1}, {"package": "libz", "version": "3.0.0", "day": 3, "x": 1},
              {"package": "BAD", "version": "3.0.0", "day": 3}, {"package": "libz", "version": "3.0.0", "day": 3.5}]:
        err(post("/yanks", b, FEED), 422, "validation_failed")
    err(yank("libz", "3.0.0", 1), 409, "stale_time")
    # a yanked release is not a plan target: oldest closing non-yanked is 3.0.0
    s, j = post("/plans", {"day": 7, "slots": 5}, OPS)
    eq(s, 201)
    eq(j["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "3.0.0"}])
    # yank after plan does not change that plan, but later plans avoid it
    eq(yank("libz", "3.0.0", 8)[0], 200)
    s, j = post("/plans", {"day": 10, "slots": 5}, OPS)
    eq(j["plan"]["upgrades"], [])       # nothing left that closes
    # scan may report a yanked release
    s, j = scan("d1", [("libz", "2.0.0")], 11)
    eq(s, 200, j)
    eq(len(exp_list()), 0)
    # idempotency
    k = key()
    eq(call("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 12}, FEED, key())[0], 201)
    r = call("POST", "/yanks", {"package": "q", "version": "1.0.0", "day": 12}, FEED, k)
    eq(r[0], 200)
    eq(call("POST", "/yanks", {"package": "q", "version": "1.0.0", "day": 12}, FEED, k), r)
    err(call("POST", "/yanks", {"package": "q", "version": "1.0.0", "day": 13}, FEED, k), 409, "idempotency_key_reuse")
    k2 = key()
    r2 = call("POST", "/yanks", {"package": "q", "version": "1.0.0", "day": 13}, FEED, k2)
    eq(r2[1]["error"]["code"], "already_yanked")
    eq(call("POST", "/yanks", {"package": "q", "version": "1.0.0", "day": 13}, FEED, k2), r2)
    # yank in other ecosystem is independent
    eq(release("q", "1.0", 13, "heron")[0], 201)
    eq(yank("q", "1.0", 13, "heron")[0], 200)


def t2_freezes():
    "REQ-freezes"
    reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}, {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": list(range(7))}])
    eq(release("libz", "1.0.0", 0)[0], 201)
    eq(release("libz", "2.0.0", 0)[0], 201)
    eq(advisory("A1", "libz", [rng(None, "2.0.0")], 80, 1, 0)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 1)[0], 200)
    # shape & auth
    s, j = freeze("d1", 14, 14, 10)
    eq((s, j), (201, {"freeze": {"deployment_id": "d1", "from": 14, "until": 14, "day": 10}}))
    err(freeze("d1", 20, 21, 10, token=FEED), 403, "forbidden")
    err(freeze("d1", 20, 21, 10, token=SCAN), 403, "forbidden")
    err(freeze("d1", 20, 21, 10, token=None), 401, "unauthenticated") if False else None
    err(call("POST", "/freezes", {"deployment_id": "d1", "from": 20, "until": 21, "day": 10}, None, key()), 401, "unauthenticated")
    err(freeze("d3", 20, 21, 10, token=T1), 404, "not_found")          # foreign deployment
    err(freeze("nope", 20, 21, 10), 404, "not_found")
    err(freeze("nope", 20, 21, 10, token=T1), 404, "not_found")
    eq(freeze("d1", 50, 51, 10, token=T1)[0], 201)                      # team: own
    eq(freeze("d3", 50, 51, 10, token=T2)[0], 201)
    eq(summary()["day"], 10)
    for b in [{"from": 20, "until": 21, "day": 10}, {"deployment_id": "d1", "until": 21, "day": 10}, {"deployment_id": "d1", "from": 20, "day": 10},
              {"deployment_id": "d1", "from": 20, "until": 21}, {"deployment_id": "d1", "from": 9, "until": 21, "day": 10},
              {"deployment_id": "d1", "from": 20, "until": 19, "day": 10}, {"deployment_id": "d1", "from": 20, "until": 21, "day": 10, "x": 1},
              {"deployment_id": "d1", "from": -1, "until": 21, "day": 10}, {"deployment_id": "d1", "from": 20.5, "until": 21, "day": 10},
              {"deployment_id": "d1", "from": True, "until": 21, "day": 10}, {"deployment_id": "d1", "from": "20", "until": 21, "day": 10},
              {"deployment_id": "d1", "from": 20, "until": 2 ** 63, "day": 10}, {"deployment_id": "d1", "from": 20, "until": 21, "day": 2 ** 63},
              {"deployment_id": 5, "from": 20, "until": 21, "day": 10}]:
        err(post("/freezes", b, OPS), 422, "validation_failed")
    err(freeze("d1", 20, 21, 5), 409, "stale_time")
    # idempotent
    k = key()
    r = call("POST", "/freezes", {"deployment_id": "d1", "from": 60, "until": 62, "day": 10}, OPS, k)
    eq(r[0], 201)
    eq(call("POST", "/freezes", {"deployment_id": "d1", "from": 60, "until": 62, "day": 10}, OPS, k), r)
    err(call("POST", "/freezes", {"deployment_id": "d1", "from": 60, "until": 63, "day": 10}, OPS, k), 409, "idempotency_key_reuse")
    # plan boundaries (d1 windows: days with mod 7 in {0,3}); freeze 14..14 exists
    def plan(day, slots=3):
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        eq(s, 201, j)
        return j["plan"]["upgrades"]
    eq(len(plan(10)), 1)                                   # not frozen
    eq(plan(14), [])                                       # from == until == plan day
    eq(len(plan(17)), 1)                                   # after freeze
    eq(freeze("d1", 21, 22, 17)[0], 201)
    eq(plan(21), [])                                       # first day of freeze
    eq(freeze("d1", 24, 24, 24)[0], 201)                   # from == until == day; raises highest day
    eq(plan(24), [])
    eq(freeze("d1", 25, 28, 25)[0], 201)
    eq(plan(28), [])                                       # until == plan day (frozen)
    eq(len(plan(31)), 1)                                   # day after until
    eq(freeze("d1", 35, 36, 31)[0], 201)
    eq(plan(35), [])
    eq(len(plan(38)), 1)                                   # outside the freeze
    # frozen regardless of windows: d3 (all windows) frozen 50..51
    eq(scan("d3", [("libz", "1.0.0")], 38)[0], 200)
    ups = plan(50)
    check(all(u["deployment_id"] != "d3" for u in ups), "frozen d3 upgraded")
    ups = plan(51)
    check(all(u["deployment_id"] != "d3" for u in ups))
    ups = plan(52)
    check(any(u["deployment_id"] == "d3" for u in ups))
    # freezing does not change what runs or exposures
    eq(len(exp_list()), 2)


# ====================================================== stage-1 export import
def _bg_stage1():
    r = sh("cd %s/../../stage-1 && docker build -q -t exposure-stage1-frozen . 2>&1 | tail -1" % os.path.dirname(os.path.abspath(__file__)))
    check(r.returncode == 0, "stage-1 image build failed: %s" % (r.stdout + r.stderr)[-300:])
    sh("docker rm -f vexp-s1 >/dev/null 2>&1")
    r = sh("docker run -d --name vexp-s1 -p 18081:18081 -e PORT=18081 exposure-stage1-frozen")
    check(r.returncode == 0, "stage-1 run failed: " + r.stderr[-300:])
    t0 = time.time()
    while time.time() - t0 < 60:
        try:
            if call("GET", "/health", target="127.0.0.1:18081", timeout=2, norm=False)[0] == 200:
                return
        except Exception:
            pass
        time.sleep(0.4)
    raise AssertionError("stage-1 service not healthy")


def t2_import_stage1():
    "REQ-import of stage-1 export"
    S1 = "127.0.0.1:18081"
    _bg_stage1()
    rec = []     # (path, body, token, key, status, parsed, raw)

    def s1(method, path, body=None, token=None, idem=None):
        r = call(method, path, body, token, idem, target=S1, norm=False)
        return r, call.last_raw

    def s1post(path, body, token, k=None):
        k = k or key()
        (st, js), raw = s1("POST", path, body, token, k)
        rec.append((path, body, token, k, st, js, raw))
        return st, js
    try:
        reset(target=S1)
        for v in ["1.0.0", "1.1.0", "1.2.0", "1.10.0"]:
            eq(s1post("/releases", {"package": "libz", "version": v, "day": 0}, FEED)[0], 201)
        eq(s1post("/releases", {"package": "libq", "version": "2.0.0", "day": 0}, FEED)[0], 201)
        eq(s1post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.2.0")], "severity": 95, "likelihood": 5, "day": 1}, FEED)[0], 201)
        eq(s1post("/advisories", {"advisory_id": "A2", "package": "libq", "ranges": [rng("1.0.0", None)], "severity": 40, "likelihood": 5, "day": 1}, FEED)[0], 201) if False else None
        eq(s1post("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN)[0], 200)
        eq(s1post("/deployments/d3/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}, {"package": "libq", "version": "2.0.0"}]}, SCAN)[0], 200)
        eq(s1post("/advisories/A1/exploited", {"day": 4}, FEED)[0], 200)
        eq(s1post("/deployments/d2/changes", {"day": 5, "criticality": 1, "windows": [2, 3]}, OPS)[0], 200)
        eq(s1post("/tokens", {"team_id": "t2", "token": "t2-s1new", "day": 6}, OPS)[0], 200)
        eq(s1post("/tokens", {"feed": True, "token": "feed-s1new", "day": 6}, OPS)[0], 200) if False else None
        st_plan, js_plan = s1post("/plans", {"day": 7, "slots": 2}, OPS)
        eq(st_plan, 201)
        eq(s1post("/releases", {"package": "libz", "version": "1.11.0", "day": 9}, FEED)[0], 201)
        eq(s1post("/releases", {"package": "libz", "version": "1.0.0", "day": 9}, FEED)[0], 409)     # refusal
        eq(s1post("/releases", {"package": "libz", "version": "1.12.0", "day": 1}, FEED)[0], 409)    # stale refusal
        (s_, doc), _ = s1("GET", "/_test/export")
        eq(s_, 200)
        snap1 = {}
        for p, t in [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d1", OPS), ("/deployments/d3", "t2-s1new"), ("/advisories/A1", OPS)]:
            (s_, js), _ = s1("GET", p, None, t)
            eq(s_, 200)
            snap1[p] = js
    finally:
        sh("docker rm -f vexp-s1 >/dev/null 2>&1")
    os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"), exist_ok=True)
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "stage1_export.json"), "w") as f:
        json.dump(doc, f)
    # stage-2: pre-existing junk state then import
    reset()
    eq(release("junk", "1.0.0", 0)[0], 201)
    s, j = call("POST", "/_test/import", doc, timeout=15, norm=False)
    eq(s, 204, j)
    # all state equals the exporting service's (ecosystem=plain is the only difference)
    for p, t in [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d1", OPS), ("/deployments/d3", "t2-s1new"), ("/advisories/A1", OPS)]:
        s, js = call("GET", p, None, t, norm=True)
        eq(s, 200, p)
        eq(js, snap1[p], p)
    s, js = call("GET", "/exposures?limit=500", None, OPS, norm=False)
    check(all(e["ecosystem"] == "plain" for e in js["exposures"]) and js["exposures"], "imported packages are plain")
    err(get("/advisories/junk", OPS), 404, "not_found")
    eq(release("junk", "1.0.0", 9)[0], 201)       # junk state replaced; quarter continues
    # replays of completed stage-1 responses repeat exactly
    exact = 0
    for (p, body, tok, k, st, js, raw) in rec:
        tk = "t2-s1new" if tok == T2 else tok
        s2, js2 = call("POST", p, body, tk, k, norm=False)
        eq((s2, js2), (st, js), "replay %s" % p)
        if call.last_raw == raw:
            exact += 1
    SOFT.append("stage-1 replay byte-identical: %d/%d (parsed JSON identical for all)" % (exact, len(rec)))
    # old tokens remain taken; rotated-out unknown; new token acts
    err(post("/tokens", {"team_id": "t1", "token": T2, "day": 9}, OPS), 409, "token_taken")
    err(post("/tokens", {"team_id": "t1", "token": "t2-s1new", "day": 9}, OPS), 409, "token_taken")
    eq(get("/deployments/d3", T2)[0], 401)
    # stale day and one-plan-per-day continue
    err(release("libz", "1.13.0", 8), 409, "stale_time")
    err(post("/plans", {"day": 7, "slots": 1}, OPS), 409, "stale_time")
    s, js = post("/plans", {"day": 9, "slots": 4}, OPS)
    eq(s, 201, js)
    for u in js["plan"]["upgrades"]:
        eq(u["ecosystem"], "plain")
    err(post("/plans", {"day": 9, "slots": 4}, OPS), 409, "already_planned")
    # new ecosystems work on an imported service
    eq(release("zz", "1.0", 10, "heron")[0], 201)
    # tampered / foreign documents -> 422 and nothing changes
    before = (call("GET", "/exposures?limit=500", None, OPS)[1], summary())
    muts = []
    d1 = json.loads(json.dumps(doc))
    k0 = sorted(d1.keys())[0]
    del d1[k0]
    muts.append(d1)
    d2 = json.loads(json.dumps(doc))

    def flip(o):
        if isinstance(o, dict):
            for kk, v in o.items():
                if isinstance(v, str) and kk.lower() in ("sha256", "checksum", "digest", "hash", "sig", "signature"):
                    o[kk] = ("0" if v[:1] != "0" else "1") + v[1:]
                    return True
                if flip(v):
                    return True
        if isinstance(o, list):
            for v in o:
                if flip(v):
                    return True
        return False
    if flip(d2):
        muts.append(d2)
    muts += [{"x": 1}, [], {"format": "other", "version": 99}]
    for m in muts:
        s, j = call("POST", "/_test/import", m, norm=False)
        eq(s, 422, "tampered import accepted: keys=%s" % (list(m)[:4] if isinstance(m, dict) else m))
    eq(call("POST", "/_test/import", None, raw="{broken", norm=False)[0], 422)
    after = (call("GET", "/exposures?limit=500", None, OPS)[1], summary())
    eq(after, before)


def t2_export_roundtrip():
    "REQ-021 export/import of a stage-2 service (ecosystems, yanks, freezes)"
    reset()
    for e, v in [("heron", "1.0"), ("heron", "2.0"), ("wren", "1.0.0-rc.1"), ("crane", "1.0")]:
        eq(release("lib", v, 0, e)[0], 201)
    eq(advisory("A1", "lib", [rng(None, "2.0")], 90, 1, 1, "heron")[0], 201)
    eq(scan("d1", [("heron", "lib", "1.0.0"), ("wren", "lib", "1.0.0-rc.1")], 2)[0], 200)
    ky, kf, kp = key(), key(), key()
    ry = call("POST", "/yanks", {"package": "lib", "version": "1.0.0-rc.1", "ecosystem": "wren", "day": 3}, FEED, ky)
    rf = call("POST", "/freezes", {"deployment_id": "d1", "from": 14, "until": 15, "day": 3}, OPS, kf)
    rp = call("POST", "/plans", {"day": 7, "slots": 2}, OPS, kp)
    eq((ry[0], rf[0], rp[0]), (200, 201, 201))
    s0 = (exp_list(), summary(), get("/deployments/d1", OPS)[1])
    s, doc = call("GET", "/_test/export", norm=False)
    eq(s, 200)
    reset()
    eq(call("POST", "/_test/import", doc, timeout=15, norm=False)[0], 204)
    eq((exp_list(), summary(), get("/deployments/d1", OPS)[1]), s0)
    eq(call("POST", "/yanks", {"package": "lib", "version": "1.0.0-rc.1", "ecosystem": "wren", "day": 3}, FEED, ky), ry)
    eq(call("POST", "/freezes", {"deployment_id": "d1", "from": 14, "until": 15, "day": 3}, OPS, kf), rf)
    eq(call("POST", "/plans", {"day": 7, "slots": 2}, OPS, kp), rp)
    err(yank("lib", "1.0.0-rc.1", 8, "wren"), 409, "already_yanked")
    eq(post("/plans", {"day": 14, "slots": 2}, OPS)[1]["plan"]["upgrades"], [])      # freeze survived import
    eq(call("POST", "/_test/import", None, raw="{broken", norm=False)[0], 422)


# ====================================================== concurrency, persistence
def pct(a, p):
    a = sorted(a)
    return a[min(len(a) - 1, int(len(a) * p / 100.0))]


def run_threads(fns):
    res = [None] * len(fns)

    def w(i):
        try:
            res[i] = fns[i]()
        except Exception as e:
            res[i] = ("EXC", repr(e))
    ts = [threading.Thread(target=w, args=(i,)) for i in range(len(fns))]
    n0 = len(ALL_LAT)
    [t.start() for t in ts]
    [t.join() for t in ts]
    LAT.extend(ALL_LAT[n0:])
    return res


def t2_concurrency():
    "REQ-concurrency new endpoints"
    reset()
    for e, v in [("heron", "1.0"), ("heron", "2.0"), ("wren", "1.0.0-rc.1")]:
        eq(release("c", v, 0, e)[0], 201)
    r = run_threads([lambda: yank("c", "2.0", 1, "heron") for _ in range(50)])
    codes = sorted(x[0] for x in r)
    eq((codes.count(200), codes.count(409)), (1, 49), codes)
    r = run_threads([lambda i=i: freeze("d1", 5 + i, 6 + i, 1) for i in range(50)])
    check(all(x[0] == 201 for x in r), [x for x in r if x[0] != 201][:2])
    r = run_threads([lambda: release("c", "1.0.0", 1, "heron") for _ in range(50)])      # equivalent of "1.0"
    codes = sorted(x[0] for x in r)
    eq(codes.count(409), 50, codes)
    r = run_threads([lambda i=i: release("same%d" % (i % 5), "1.0.0-rc.%d+b%d" % ((i // 5) % 2, i), 1, "wren") for i in range(50)])
    codes = sorted(x[0] for x in r)
    eq(codes.count(201), 10, codes)      # +build ignored: 5 packages x 10 distinct pre-releases... each (pkg, rc.N) once
    k = key()
    r = run_threads([lambda: call("POST", "/yanks", {"package": "c", "version": "1.0.0-rc.1", "ecosystem": "wren", "day": 2}, FEED, k) for _ in range(50)])
    check(all(x == r[0] for x in r) and r[0][0] == 200, "same-key yank responses differ")
    r = run_threads([lambda: post("/plans", {"day": 3, "slots": 2}, OPS) for _ in range(50)])
    codes = sorted(x[0] for x in r)
    eq((codes.count(201), codes.count(409)), (1, 49), codes)
    # mixed load
    for i in range(20):
        release("m%d" % (i % 4), "1.%d" % i, 4, "heron")
    fns = []
    for i in range(50):
        m = i % 5
        if m == 0:
            fns.append(lambda i=i: scan("d%d" % (1 + i % 3), [("heron", "m%d" % (i % 4), "1.%d" % (i % 20))], 5))
        elif m == 1:
            fns.append(lambda: get("/summary", OPS))
        elif m == 2:
            fns.append(lambda: exposures(OPS, "?limit=500&ecosystem=heron"))
        elif m == 3:
            fns.append(lambda i=i: advisory("MX%d" % i, "m%d" % (i % 4), [rng(None, None)], 10, 1, 5, "heron"))
        else:
            fns.append(lambda i=i: yank("m%d" % (i % 4), "1.%d" % (i % 20), 5, "heron"))
    r = run_threads(fns)
    bad = [x for x in r if x[0] not in (200, 201, 409)]
    check(not bad, bad[:3])


def restart_hard():
    check(CONTAINER, "CONTAINER env not provided - persistence tests must run against the live container")
    r = sh("docker kill -s KILL %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    r = sh("docker start %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    check(wait_health(60), "no health after restart")


def t2_persistence():
    "REQ-004 yanks/freezes/ecosystems durable"
    reset()
    for e, v in [("heron", "1.0"), ("heron", "2.0"), ("heron", "3.0"), ("crane", "1.0")]:
        eq(release("lib", v, 0, e)[0], 201)
    eq(advisory("A1", "lib", [rng(None, "2.0")], 90, 1, 0, "heron")[0], 201)
    eq(scan("d1", [("heron", "lib", "1.0.0")], 1)[0], 200)
    ky = key()
    ry = call("POST", "/yanks", {"package": "lib", "version": "2.0.0", "ecosystem": "heron", "day": 2}, FEED, ky)
    eq(ry[0], 200)
    kf = key()
    rf = call("POST", "/freezes", {"deployment_id": "d1", "from": 14, "until": 15, "day": 3}, OPS, kf)
    eq(rf[0], 201)
    kp = key()
    rp = call("POST", "/plans", {"day": 7, "slots": 2}, OPS, kp)
    eq(rp[0], 201)
    eq(rp[1]["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "heron", "package": "lib", "version": "3.0"}])
    s0 = (exp_list(), summary(), get("/deployments/d1", OPS)[1])
    restart_hard()
    eq((exp_list(), summary(), get("/deployments/d1", OPS)[1]), s0)
    eq(call("POST", "/yanks", {"package": "lib", "version": "2.0.0", "ecosystem": "heron", "day": 2}, FEED, ky), ry)
    eq(call("POST", "/freezes", {"deployment_id": "d1", "from": 14, "until": 15, "day": 3}, OPS, kf), rf)
    eq(call("POST", "/plans", {"day": 7, "slots": 2}, OPS, kp), rp)
    err(yank("lib", "2.0", 8, "heron"), 409, "already_yanked")
    err(release("lib", "1.0.0", 8, "heron"), 409, "already_released")
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"], [{"ecosystem": "heron", "package": "lib", "version": "1.0.0"}])
    s, j = post("/plans", {"day": 14, "slots": 2}, OPS)
    eq(j["plan"]["upgrades"], [])        # still frozen after restart
    s, j = post("/plans", {"day": 21, "slots": 2}, OPS)
    eq([u["version"] for u in j["plan"]["upgrades"]], ["3.0"])     # yank (2.0) still honoured
    restart_hard()
    err(post("/plans", {"day": 21, "slots": 2}, OPS), 409, "already_planned")


ORDER = ["t2_ecosystem_shapes", "t2_ecosystem_independence", "t2_version_grammar", "t2_orderings", "t2_equivalence", "t2_plan_shared_slots",
         "t2_plan_random_oracle", "t2_yanks", "t2_freezes", "t2_import_stage1", "t2_export_roundtrip", "t2_concurrency", "t2_persistence"]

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
            print("PASS %-32s [%s]" % (name, fn.__doc__))
        except Exception as e:
            fails += 1
            tb = traceback.extract_tb(sys.exc_info()[2])[-1]
            print("FAIL %-32s [%s] line %d: %s" % (name, fn.__doc__, tb.lineno, str(e)[:500]))
    for s in SOFT:
        print("   note:", s)
    if ALL_LAT:
        print("LATENCY all-requests n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(ALL_LAT), pct(ALL_LAT, 50) * 1000, pct(ALL_LAT, 99) * 1000, max(ALL_LAT) * 1000))
    if LAT:
        print("LATENCY concurrent n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(LAT), pct(LAT, 50) * 1000, pct(LAT, 99) * 1000, max(LAT) * 1000))
    print("RESULT %d/%d passed" % (n - fails, n))
    sys.exit(1 if fails else 0)

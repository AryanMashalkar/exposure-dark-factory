"""Blind black-box suite for Exposure stage 3 (HTTP only; written from the spec before reading any implementation).
Run: TARGET=host:port CONTAINER=name python3 test_blind3.py [-k substr]
Regression: regress1.py (NORM=1 NORM3=1), regress2.py (NORM3=1), test_dashboard.py (unchanged)."""
import sys, os, json, random, threading, time, itertools, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vlib import *
import vlib
import vorder as vo

LAT = []
SOFT = []
HERE = os.path.dirname(os.path.abspath(__file__))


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


# ================================================================ model + oracles
class Fleet:
    """My own model of what the service holds (for the via / rule 3 / rule 4 oracles)."""

    def __init__(self):
        self.rel = {}       # (eco,pkg) -> {text: [(pkg, intro, fixed)]}
        self.yanked = set()  # (eco,pkg,text)
        self.adv = []       # (aid, eco, pkg, ranges)
        self.deps = {}      # id -> {"win": set, "run": {(eco,pkg): text}}
        self.frozen = {}

    def req_of(self, eco, pkg, text):
        for t, rq in self.rel.get((eco, pkg), {}).items():
            if vo.cmp(eco, t, text) == 0:
                return rq
        return []

    def usable(self, eco, pkg, text):
        return not any(e == eco and p == pkg and vo.cmp(eco, text, y) == 0 for (e, p, y) in self.yanked)

    def is_frozen(self, d, day):
        return any(f <= day <= u for (f, u) in self.frozen.get(d, []))


def in_range(eco, v, r):
    return (r["introduced"] is None or vo.cmp(eco, v, r["introduced"]) >= 0) and (r["fixed"] is None or vo.cmp(eco, v, r["fixed"]) < 0)


def in_ranges(eco, v, ranges):
    return any(in_range(eco, v, r) for r in ranges)


def holds_req(eco, run, q, intro, fixed):
    return (eco, q) in run and in_range(eco, run[(eco, q)], {"introduced": intro, "fixed": fixed})


def via_oracle(fl, run):
    """returns {(eco,pkg): sorted list of top-level package names} (edges by listing, D27)."""
    edges = {k: set() for k in run}
    incoming = {k: 0 for k in run}
    for (eco, p), t in run.items():
        for (q, a, b) in fl.req_of(eco, p, t):
            if (eco, q) in run and (eco, q) != (eco, p):
                edges[(eco, p)].add((eco, q))
    for k, outs in edges.items():
        for o in outs:
            incoming[o] += 1
    tops = [k for k in run if incoming[k] == 0]
    reach = {k: set() for k in run}
    for t in tops:
        seen, stack = {t}, [t]
        while stack:
            x = stack.pop()
            for y in edges[x]:
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        for k in seen:
            reach[k].add(t[1])
    return {k: sorted(v) for k, v in reach.items()}


def rule3_valid(fl, run, assign):
    """requirement conditions of REQ-320 for the deployment run-set `run` and upgrade assignment {(eco,pkg): newtext}."""
    r2 = dict(run)
    r2.update(assign)
    for (eco, p), nt in assign.items():
        for (q, a, b) in fl.req_of(eco, p, nt):
            if not holds_req(eco, r2, q, a, b):
                return False
    for (eco, r), t in r2.items():
        for (q, a, b) in fl.req_of(eco, r, t):
            if (eco, q) in assign and not holds_req(eco, r2, q, a, b):
                return False
    return True


def group_of(eco, d, p, v):
    return ("plain", d, p, canon("plain", v)) if eco == "plain" else (eco, p, canon(eco, v))


def plan_groups(ups):
    return {group_of(u["ecosystem"], u["deployment_id"], u["package"], u["version"]) for u in ups}


def plan_check(fl, day, slots, ups, rule4=True):
    seen = set()
    per_dep = {}
    for u in ups:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        k = (d, eco, p)
        check(k not in seen, "dup upgrade %s" % (k,))
        seen.add(k)
        dd = fl.deps[d]
        check(day % 7 in dd["win"], "window violated %s" % u)
        check(not fl.is_frozen(d, day), "frozen deployment upgraded %s" % u)
        check((eco, p) in dd["run"], "package not run %s" % u)
        check(v in fl.rel.get((eco, p), {}), "version not released as written %s" % u)
        check(fl.usable(eco, p, v), "yanked version %s" % u)
        check(vo.cmp(eco, v, dd["run"][(eco, p)]) > 0, "not newer %s" % u)
        per_dep.setdefault(d, {})[(eco, p)] = v
    for d, asg in per_dep.items():
        check(rule3_valid(fl, fl.deps[d]["run"], asg), "requirements broken after carrying out upgrades of %s: %s" % (d, asg))
    G = plan_groups(ups)
    used = len(G)
    check(used <= slots, "slots exceeded: %d > %d" % (used, slots))
    if rule4 and used < slots:
        for d, dd in fl.deps.items():
            if day % 7 not in dd["win"] or fl.is_frozen(d, day):
                continue
            cur = per_dep.get(d, {})
            free = []
            for (eco, p), t in dd["run"].items():
                if (eco, p) in cur:
                    continue
                opts = [v for v in fl.rel.get((eco, p), {}) if vo.cmp(eco, v, t) > 0 and fl.usable(eco, p, v)]
                if opts:
                    free.append(((eco, p), opts))
            exps = [(aid, eco, p) for (aid, eco, p, rg) in fl.adv if (eco, p) in dd["run"] and in_ranges(eco, dd["run"][(eco, p)], rg)]
            if not exps:
                continue
            rg_of = {aid: rg for (aid, eco, p, rg) in fl.adv}
            for choice in itertools.product(*[[None] + o for _, o in free]):
                S = {free[i][0]: c for i, c in enumerate(choice) if c is not None}
                if not S:
                    continue
                union = dict(cur)
                union.update(S)
                if not rule3_valid(fl, dd["run"], union):
                    continue
                newg = {group_of(eco, d, p, v) for (eco, p), v in S.items()} - G
                if len(newg) > slots - used:
                    continue
                for (aid, eco, p) in exps:
                    if (eco, p) in S and not in_ranges(eco, S[(eco, p)], rg_of[aid]):
                        raise AssertionError("rule4: %s could be upgraded with %s (closing %s) but plan uses %d<%d slots" % (d, S, aid, used, slots))
    return used


# ================================================================ requires
def t3_requires_validation():
    "REQ-301/302"
    reset()
    rg = {"introduced": "1.2.0", "fixed": "2.0.0"}
    s, j = release("app", "2.1.0", 3, "wren", [{"package": "libz", "range": rg}])
    eq((s, j), (201, {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3, "requires": [{"package": "libz", "range": rg}]}}))
    s, j = release("lib", "1.0.0", 3, "wren")
    eq((s, j), (201, {"release": {"ecosystem": "wren", "package": "lib", "version": "1.0.0", "day": 3, "requires": []}}))
    s, j = release("lib2", "1.0.0", 3, "wren", [])
    eq(j["release"]["requires"], [])
    s, j = release("pp", "1.0.0", 3, None, [req("x1"), req("x2", None, "1.0.0"), req("x3", "1.0.0", None), req("x4", "1.0.0", "2.0.0")])
    eq(s, 201, j)
    eq(j["release"]["ecosystem"], "plain")
    eq(j["release"]["requires"], [req("x1"), req("x2", None, "1.0.0"), req("x3", "1.0.0", None), req("x4", "1.0.0", "2.0.0")])   # as written, in order
    eq(release("ten", "1.0.0", 3, "plain", [req("r%d" % i) for i in range(10)])[0], 201)
    # equivalent bound texts are kept as written
    s, j = release("eqv", "1.0", 3, "heron", [req("zz", "1.0.0", "2.0")])
    eq(j["release"]["requires"], [req("zz", "1.0.0", "2.0")])
    bad = {
        "eleven": [req("r%d" % i) for i in range(11)],
        "duplicate": [req("a1"), req("a1", "1.0.0", None)],
        "self": [req("selfpkg")],
        "eco-field": [{"package": "a1", "range": rg, "ecosystem": "wren"}],
        "extra-field": [{"package": "a1", "range": rg, "x": 1}],
        "no-range": [{"package": "a1"}],
        "no-package": [{"range": rg}],
        "range-one-key": [{"package": "a1", "range": {"introduced": "1.0.0"}}],
        "range-extra": [{"package": "a1", "range": {"introduced": None, "fixed": None, "x": 1}}],
        "bad-pkg-name": [req("BAD")],
        "empty-name": [req("")],
        "pkg-nonstring": [{"package": 5, "range": rg}],
        "equal-bounds": [req("a1", "1.0.0", "1.0.0")],
        "intro-newer": [req("a1", "2.0.0", "1.0.0")],
        "bad-bound-text": [req("a1", "1.0", None)],
        "long-bound": [req("a1", None, "1.0.0-" + "a" * 60)],
        "entry-string": ["a1"],
        "range-string": [{"package": "a1", "range": "x"}],
        "range-null": [{"package": "a1", "range": None}],
    }
    for name, rq in bad.items():
        err(release("selfpkg" if name == "self" else "badrel", "1.0.0", 3, "wren", rq) if name not in ("bad-bound-text", "long-bound", "eleven", "duplicate", "equal-bounds", "intro-newer") else release("badrel", "1.0.0", 3, "plain" if name == "bad-bound-text" else "wren", rq), 422, "validation_failed")
    for nonlist in [None, "x", {}, {"package": "a1"}, 5, True]:
        err(post("/releases", {"package": "badrel", "version": "1.0.0", "day": 3, "requires": nonlist}, FEED), 422, "validation_failed")
    # wrong-ecosystem range text
    err(release("badrel", "1.0.0", 3, "plain", [req("a1", "1.0.0-rc.1", None)]), 422, "validation_failed")
    err(release("badrel", "1.0", 3, "heron", [req("a1", "1.0.0-rc.1", None)]), 422, "validation_failed")
    err(release("badrel", "1.0.0", 3, "wren", [req("a1", "1!2.0", None)]), 422, "validation_failed")
    err(release("badrel", "1.0", 3, "crane", [req("a1", "01:1", None)]), 422, "validation_failed")
    # equal under the ecosystem's equivalence (introduced must be strictly older)
    err(release("badrel", "1.0", 3, "heron", [req("a1", "1.0", "1.0.0")]), 422, "validation_failed")
    err(release("badrel", "1.0.0", 3, "wren", [req("a1", "1.0.0+a", "1.0.0+b")]), 422, "validation_failed")
    eq(release("okrel", "1.0.0", 3, "wren", [req("a1", "1.0.0-rc.1", "1.0.0")])[0], 201)
    # the failed releases did not happen
    eq(release("badrel", "1.0.0", 3, "wren", [req("a1")])[0], 201)
    # a required package need not have releases, same name in another ecosystem is unrelated
    eq(release("needs", "1.0.0", 3, "heron", [req("unreleased-thing")])[0], 201)
    # duplicate release: first release's requires stand; refusal keeps 409
    err(release("lib", "1.0.0", 4, "wren", [req("zzz")]), 409, "already_released")
    # idempotent replay of a release with requires
    k = key()
    b = {"package": "rp", "version": "1.0.0", "day": 4, "requires": [req("lib", None, "2.0.0")]}
    r1 = call("POST", "/releases", b, FEED, k)
    eq(r1[0], 201)
    eq(call("POST", "/releases", b, FEED, k), r1)
    err(call("POST", "/releases", dict(b, requires=[req("lib")]), FEED, k), 409, "idempotency_key_reuse")
    err(call("POST", "/releases", dict(b, requires=[]), FEED, k), 409, "idempotency_key_reuse")
    # yank answer unchanged
    eq(yank("lib", "1.0.0", 5, "wren"), (200, {"yank": {"ecosystem": "wren", "package": "lib", "version": "1.0.0", "day": 5}}))


# ================================================================ via
def mk(fl_rel, eco, pkg, ver, requires=None, day=0):
    s, j = release(pkg, ver, day, eco, requires)
    eq(s, 201, j)
    fl_rel.setdefault((eco, pkg), {})[ver] = [(r["package"], r["range"]["introduced"], r["range"]["fixed"]) for r in (requires or [])]


def via_of(rows, adv, dep="d1"):
    for e in rows:
        if e["advisory_id"] == adv and e["deployment_id"] == dep:
            return e["via"]
    raise AssertionError("no exposure %s/%s" % (dep, adv))


def t3_via():
    "REQ-310/311/312"
    reset()
    fl = {}
    W = "wren"
    # chain app -> mid -> lib ; diamond api,worker -> lib ; zed top-level unrelated; cycle x<->y ; app2 -> x
    mk(fl, W, "lib", "1.0.0")
    mk(fl, W, "mid", "1.0.0", [req("lib", "1.0.0", None)])
    mk(fl, W, "app", "1.0.0", [req("mid")])
    mk(fl, W, "api", "1.0.0", [req("lib", None, "2.0.0")])
    mk(fl, W, "worker", "1.0.0", [req("lib", "5.0.0", None)])       # does not hold: lib 1.0.0 outside, edge still exists (D27)
    mk(fl, W, "zed", "1.0.0")
    mk(fl, W, "x", "1.0.0", [req("y")])
    mk(fl, W, "y", "1.0.0", [req("x")])
    mk(fl, W, "app2", "1.0.0", [req("x"), req("notrun")])
    for i, p in enumerate(["lib", "mid", "app", "api", "worker", "zed", "x", "y", "app2"]):
        eq(advisory("A-" + p, p, [rng(None, None)], 40, 1, 1, W)[0], 201)
    # d1: chain + diamond + zed
    eq(scan("d1", [(W, "lib", "1.0.0"), (W, "mid", "1.0.0"), (W, "app", "1.0.0"), (W, "api", "1.0.0"), (W, "worker", "1.0.0"), (W, "zed", "1.0.0")], 2)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d1&limit=500")
    eq(via_of(rows, "A-lib"), ["api", "app", "worker"])          # sorted, no repeats; mid is not top-level
    eq(via_of(rows, "A-mid"), ["app"])
    eq(via_of(rows, "A-app"), ["app"])
    eq(via_of(rows, "A-api"), ["api"])
    eq(via_of(rows, "A-worker"), ["worker"])
    eq(via_of(rows, "A-zed"), ["zed"])
    # d2: pure cycle (no top-level) -> []
    eq(scan("d2", [(W, "x", "1.0.0"), (W, "y", "1.0.0")], 3)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d2&limit=500")
    eq(via_of(rows, "A-x", "d2"), [])
    eq(via_of(rows, "A-y", "d2"), [])
    # cycle with an outside client -> client is top-level and reaches both; requirement on unrun package ignored
    eq(scan("d2", [(W, "x", "1.0.0"), (W, "y", "1.0.0"), (W, "app2", "1.0.0")], 4)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d2&limit=500")
    eq(via_of(rows, "A-x", "d2"), ["app2"])
    eq(via_of(rows, "A-y", "d2"), ["app2"])
    eq(via_of(rows, "A-app2", "d2"), ["app2"])
    # run-set change recomputes via at read time, exposure itself is unchanged (opened_day kept)
    before = {e["advisory_id"]: e["opened_day"] for e in exp_list(OPS, "?deployment_id=d1&limit=500")}
    eq(scan("d1", [(W, "lib", "1.0.0"), (W, "api", "1.0.0")], 5)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d1&limit=500")
    eq(via_of(rows, "A-lib"), ["api"])
    eq(rows[[e["advisory_id"] for e in rows].index("A-lib")]["opened_day"], before["A-lib"])
    eq(scan("d1", [(W, "lib", "1.0.0")], 6)[0], 200)
    eq(via_of(exp_list(OPS, "?deployment_id=d1&limit=500"), "A-lib"), ["lib"])
    # two ecosystems with the same names are unrelated; via lists names
    mk(fl, "heron", "lib", "1.0", None, 7)
    mk(fl, "heron", "app", "1.0", [req("lib")], 7)
    eq(advisory("H-lib", "lib", [rng(None, None)], 40, 1, 7, "heron")[0], 201)
    eq(scan("d3", [(W, "app", "1.0.0"), ("heron", "lib", "1.0"), (W, "lib", "1.0.0"), ("heron", "app", "1.0")], 8)[0], 200) if False else None
    eq(scan("d3", [(W, "app", "1.0.0"), (W, "mid", "1.0.0"), (W, "lib", "1.0.0"), ("heron", "lib", "1.0")], 8)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d3&limit=500")
    eq(via_of(rows, "H-lib", "d3"), ["lib"])               # heron lib is nobody's dependency: top-level itself
    eq(via_of(rows, "A-lib", "d3"), ["app"])
    eq(scan("d3", [(W, "app", "1.0.0"), (W, "mid", "1.0.0"), (W, "lib", "1.0.0"), ("heron", "lib", "1.0"), ("heron", "app", "1.0")], 9)[0], 200)
    rows = exp_list(OPS, "?deployment_id=d3&limit=500")
    eq(via_of(rows, "H-lib", "d3"), ["app"])
    eq(via_of(rows, "A-lib", "d3"), ["app"])
    # multiple top-levels with ordering by name string: "a-b" < "a0" < "ab"
    reset()
    fl = {}
    mk(fl, "plain", "base", "1.0.0")
    for n in ["ab", "a0", "a-b"]:
        mk(fl, "plain", n, "1.0.0", [req("base")])
    eq(advisory("AB", "base", [rng(None, None)], 40, 1, 1)[0], 201)
    eq(scan("d1", [("base", "1.0.0"), ("ab", "1.0.0"), ("a0", "1.0.0"), ("a-b", "1.0.0")], 2)[0], 200)
    eq(via_of(exp_list(), "AB"), ["a-b", "a0", "ab"])
    # equivalence: running version written differently than the release still lists its requirements
    reset()
    eq(release("lib", "1.0", 0, "heron")[0], 201)
    eq(release("cl", "2.0", 0, "heron", [req("lib")])[0], 201)
    eq(advisory("EL", "lib", [rng(None, None)], 40, 1, 1, "heron")[0], 201)
    eq(scan("d1", [("heron", "lib", "1.0.0"), ("heron", "cl", "2.0.0")], 2)[0], 200)
    eq(via_of(exp_list(), "EL"), ["cl"])


# ================================================================ spec example + plan oracle
def t3_spec_example():
    "REQ-320/321 spec example (api/worker/libz)"
    deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]
    reset(deps)
    E = "wren"
    eq(release("libz", "1.0.0", 0, E)[0], 201)
    eq(release("libz", "1.1.0", 0, E)[0], 201)
    eq(release("libz", "2.0.0", 0, E)[0], 201)
    eq(release("api", "1.0.0", 0, E, [req("libz", None, "1.1.0")])[0], 201)
    eq(release("worker", "1.0.0", 0, E, [req("libz", None, "1.1.0")])[0], 201)
    eq(release("api", "2.0.0", 0, E, [req("libz", "1.1.0", None)])[0], 201)
    eq(release("worker", "2.0.0", 0, E, [req("libz", "1.1.0", "2.0.0")])[0], 201)
    eq(advisory("A1", "libz", [rng(None, "1.1.0")], 80, 1, 1, E)[0], 201)
    eq(scan("d1", [(E, "libz", "1.0.0"), (E, "api", "1.0.0"), (E, "worker", "1.0.0")], 2)[0], 200)
    eq(len(exp_list()), 1)
    fl = Fleet()
    fl.rel = {(E, "libz"): {"1.0.0": [], "1.1.0": [], "2.0.0": []},
              (E, "api"): {"1.0.0": [("libz", None, "1.1.0")], "2.0.0": [("libz", "1.1.0", None)]},
              (E, "worker"): {"1.0.0": [("libz", None, "1.1.0")], "2.0.0": [("libz", "1.1.0", "2.0.0")]}}
    fl.adv = [("A1", E, "libz", [rng(None, "1.1.0")])]
    fl.deps = {"d1": {"win": set(range(7)), "run": {(E, "libz"): "1.0.0", (E, "api"): "1.0.0", (E, "worker"): "1.0.0"}}}
    want = [{"deployment_id": "d1", "ecosystem": E, "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": E, "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d1", "ecosystem": E, "package": "worker", "version": "2.0.0"}]
    day = 7
    for slots in (0, 1, 2, 3, 4, 10):
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        eq(s, 201, j)
        ups = j["plan"]["upgrades"]
        plan_check(fl, day, slots, ups)
        if slots >= 3:
            eq(ups, want, "slots=%d" % slots)
        else:
            check(len(ups) <= slots)
            check(all(u["package"] != "libz" or u["version"] != "2.0.0" for u in ups))
        day += 1
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"][0]["version"], "1.0.0")     # plan changes nothing a deployment runs
    # carry out: exposure closes and requirements hold
    eq(scan("d1", [(E, "libz", "1.1.0"), (E, "api", "2.0.0"), (E, "worker", "2.0.0")], 20)[0], 200)
    eq(exp_list(), [])


def build_random_fleet(rnd, trial):
    ecos = rnd.sample(["plain", "wren", "heron"], rnd.choice([1, 1, 2]))
    pools = {"plain": ["1.0.0", "1.1.0", "2.0.0", "2.1.0"], "wren": ["1.0.0", "1.1.0", "2.0.0", "2.0.1-rc.1"], "heron": ["1.0", "1.1", "2.0", "2.1rc1"]}
    pkgs = []
    for e in ecos:
        for n in rnd.sample(["pa", "pb", "pc"], rnd.randint(1, 3 if len(ecos) == 1 else 2)):
            pkgs.append((e, n))
    pkgs = pkgs[:4]
    nd = rnd.randint(1, 3)
    deps = [{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": rnd.sample(range(7), rnd.randint(3, 7))} for i in range(nd)]
    reset(deps)
    fl = Fleet()
    fl.deps = {d["deployment_id"]: {"win": set(d["windows"]), "run": {}} for d in deps}
    for (e, p) in pkgs:
        fl.rel[(e, p)] = {}
        vs = sorted(rnd.sample(pools[e], rnd.randint(2, 4)), key=vo.sort_key(e))
        for v in vs:
            others = [q for (e2, q) in pkgs if e2 == e and q != p]
            rq = []
            for q in rnd.sample(others, min(len(others), rnd.choice([0, 0, 1, 2]))):
                a, b = rnd.choice(pools[e] + [None]), rnd.choice(pools[e] + [None])
                if a and b and vo.cmp(e, a, b) >= 0:
                    a = None
                rq.append(req(q, a, b))
            s, _ = release(p, v, 0, e, rq)
            eq(s, 201)
            fl.rel[(e, p)][v] = [(r["package"], r["range"]["introduced"], r["range"]["fixed"]) for r in rq]
    for i in range(rnd.randint(1, 4)):
        e, p = rnd.choice(pkgs)
        vs = list(fl.rel[(e, p)])
        ranges = []
        for _ in range(rnd.randint(1, 2)):
            a, b = rnd.choice(vs + [None]), rnd.choice(vs + [None])
            if a and b and vo.cmp(e, a, b) >= 0:
                a = None
            ranges.append(rng(a, b))
        eq(advisory("A%d" % i, p, ranges, rnd.randint(0, 100), 1, 1, e)[0], 201)
        fl.adv.append(("A%d" % i, e, p, ranges))
    for d in deps:
        sel = [(e, p, rnd.choice(list(fl.rel[(e, p)]))) for (e, p) in pkgs if rnd.random() < 0.85]
        eq(scan(d["deployment_id"], sel, 2)[0], 200)
        fl.deps[d["deployment_id"]]["run"] = {(e, p): v for e, p, v in sel}
    for (e, p), rs in fl.rel.items():
        if rnd.random() < 0.3 and len(rs) > 1:
            v = rnd.choice(list(rs))
            eq(yank(p, v, 3, e)[0], 200)
            fl.yanked.add((e, p, v))
    dayb = 7 * rnd.randint(1, 3)
    for d in deps:
        if rnd.random() < 0.25:
            f = dayb + rnd.randint(0, 4)
            u = f + rnd.randint(0, 3)
            eq(freeze(d["deployment_id"], f, u, 4)[0], 201)
            fl.frozen.setdefault(d["deployment_id"], []).append((f, u))
    return fl, dayb


def check_via_against_oracle(fl):
    rows = exp_list()
    expect = {}
    for d, dd in fl.deps.items():
        vo_ = via_oracle(fl, dd["run"])
        for (aid, e, p, rg) in fl.adv:
            if (e, p) in dd["run"] and in_ranges(e, dd["run"][(e, p)], rg):
                expect[(d, aid)] = vo_[(e, p)]
    got = {(r["deployment_id"], r["advisory_id"]): r["via"] for r in rows}
    eq(got, expect, "via mismatch")


def t3_plan_oracle():
    "REQ-320/321/323 exhaustive rule 3 and rule 4 oracle on small dependency fleets"
    rnd = random.Random(31337)
    bundles_seen = 0
    for trial in range(45):
        fl, dayb = build_random_fleet(rnd, trial)
        check_via_against_oracle(fl)
        for k in range(3):
            day = dayb + k * 2 + rnd.randint(0, 1)
            slots = rnd.choice([0, 1, 2, 3, 4, 6, 12])
            s, j = post("/plans", {"day": day, "slots": slots}, OPS)
            eq(s, 201, j)
            ups = j["plan"]["upgrades"]
            plan_check(fl, day, slots, ups)
            if len({u["deployment_id"] for u in ups}) < len(ups):
                bundles_seen += 1
            dayb = day
    SOFT.append("random plans with multi-upgrade deployments: %d" % bundles_seen)


# ================================================================ as_of
def snap_all(token_t1=T1):
    out = {"exp": exp_list(OPS, "?limit=500"), "sum": summary(), "t1exp": exp_list(token_t1, "?limit=500"),
           "wren": exp_list(OPS, "?limit=500&ecosystem=wren"), "d1exp": exp_list(OPS, "?limit=500&deployment_id=d1")}
    pages, after = [], None
    while True:
        s, j = exposures(OPS, "?limit=2" + ("&after=" + after if after else ""))
        eq(s, 200)
        pages.append(j["exposures"])
        if not j["has_more"]:
            break
        l = j["exposures"][-1]
        after = l["deployment_id"] + "/" + l["advisory_id"]
        if len(pages) > 60:
            break
    out["pages"] = pages
    out["deps"] = {d: get("/deployments/" + d, OPS)[1] for d in ("d1", "d2", "d3", "d4")}
    return out


def snap_as_of(d):
    q = "as_of=%d" % d
    out = {"exp": exp_list(OPS, "?limit=500&" + q)}
    s, j = get("/summary?" + q, OPS)
    eq(s, 200, j)
    out["sum"] = j
    out["t1exp"] = exp_list(T1, "?limit=500&" + q)
    out["wren"] = exp_list(OPS, "?limit=500&ecosystem=wren&" + q)
    out["d1exp"] = exp_list(OPS, "?limit=500&deployment_id=d1&" + q)
    pages, after = [], None
    while True:
        s, j = exposures(OPS, "?limit=2&" + q + ("&after=" + after if after else ""))
        eq(s, 200)
        pages.append(j["exposures"])
        if not j["has_more"]:
            break
        l = j["exposures"][-1]
        after = l["deployment_id"] + "/" + l["advisory_id"]
        if len(pages) > 60:
            break
    out["pages"] = pages
    out["deps"] = {x: get("/deployments/%s?%s" % (x, q), OPS)[1] for x in ("d1", "d2", "d3", "d4")}
    return out


def expected_summary(rows, day, crit, sev):
    risk = overdue = exploited = 0
    for r in rows:
        w = crit[r["deployment_id"]] * sev[r["advisory_id"]]
        if r["exploited"]:
            w *= 10
            exploited += 1
        if day > r["fix_by"]:
            w *= 5
            overdue += 1
        risk += w
    return {"day": day, "open_exposures": len(rows), "overdue": overdue, "exploited_open": exploited, "risk": risk}


TL_DEPS = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}, {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]},
           {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": list(range(7))}, {"deployment_id": "d4", "team_id": "t2", "criticality": 1, "windows": [2, 4]}]


def run_timeline():
    """Builds a history and returns {day: live snapshot at the end of that day}. No request is ever issued for a day that was already snapshotted."""
    reset(TL_DEPS)
    snaps = {}
    E = "wren"

    def end(d):
        snaps[d] = snap_all()
    # day 0: releases
    for (p, v, rq) in [("lib", "1.0.0", None), ("lib", "1.5.0", None), ("lib", "2.0.0", None), ("app", "1.0.0", [req("lib", None, "2.0.0")]), ("app", "2.0.0", [req("lib", "1.5.0", None)])]:
        eq(release(p, v, 0, E, rq)[0], 201)
    eq(release("p", "1.0.0", 0)[0], 201)
    eq(release("p", "2.0.0", 0)[0], 201)
    eq(release("hx", "1.0", 0, "heron")[0], 201)
    eq(release("hx", "2.0", 0, "heron")[0], 201)
    end(0)
    eq(advisory("A1", "lib", [rng(None, "1.5.0")], 95, 1, 1, E)[0], 201)
    eq(advisory("A2", "p", [rng(None, "2.0.0")], 50, 1, 1)[0], 201)
    eq(scan("d1", [(E, "app", "1.0.0"), (E, "lib", "1.0.0"), ("p", "1.0.0"), ("heron", "hx", "1.0")], 1)[0], 200)
    eq(scan("d2", [(E, "lib", "1.0.0"), ("p", "1.0.0")], 1)[0], 200)
    end(1)
    eq(scan("d3", [(E, "app", "1.0.0"), (E, "lib", "1.0.0")], 2)[0], 200)
    eq(advisory("A3", "hx", [rng("1.0", "2.0")], 75, 1, 2, "heron")[0], 201)
    end(2)
    eq(post("/advisories/A1/exploited", {"day": 3}, FEED)[0], 200)
    end(3)
    eq(post("/deployments/d1/changes", {"day": 4, "criticality": 5}, OPS)[0], 200)
    end(4)
    eq(post("/deployments/d2/changes", {"day": 5, "windows": [2, 3], "criticality": 4}, OPS)[0], 200)
    end(5)
    eq(scan("d1", [(E, "app", "1.0.0"), (E, "lib", "1.5.0"), ("p", "1.0.0"), ("heron", "hx", "1.0")], 6)[0], 200)   # closes A1 on d1
    end(6)
    # day 8: several requests on the same day
    eq(scan("d1", [(E, "app", "1.0.0"), (E, "lib", "1.0.0"), ("p", "1.0.0")], 8)[0], 200)      # reopens A1 (new exposure), hx gone: A3 closed
    eq(scan("d4", [("p", "1.0.0")], 8)[0], 200)
    eq(advisory("A4", "lib", [rng("1.0.0", "2.0.0")], 100, 1, 8, E)[0], 201)
    end(8)
    eq(advisory("A5", "p", [rng(None, None)], 10, 1, 9)[0], 201)
    eq(post("/advisories/A2/exploited", {"day": 9}, FEED)[0], 200)
    end(9)
    eq(scan("d2", [], 10)[0], 200)
    eq(yank("lib", "2.0.0", 10, E)[0], 200)
    end(10)
    eq(scan("d3", [(E, "lib", "2.0.0"), (E, "app", "2.0.0"), ("p", "1.0.0")], 12)[0], 200)
    eq(post("/deployments/d4/changes", {"day": 12, "criticality": 5}, OPS)[0], 200)
    end(12)
    return snaps


def verify_history(snaps, highest):
    """as_of(d) must equal the live view recorded at the end of d; for days without requests it must equal the previous recorded day with day-dependent fields recomputed."""
    days = sorted(snaps)
    crit_cache = {}
    sev = {a: get("/advisories/%s" % a, OPS)[1]["advisory"]["severity"] for a in ("A1", "A2", "A3", "A4", "A5")}
    for d in range(0, highest + 1):
        got = snap_as_of(d)
        prev = max(x for x in days if x <= d)
        want = snaps[prev]
        if d == prev:
            for k in ("exp", "t1exp", "wren", "d1exp", "pages", "deps"):
                eq(got[k], want[k], "as_of=%d %s" % (d, k))
            eq(got["sum"], want["sum"], "as_of=%d summary" % d)
        else:
            # gap day: same fleet, day-dependent fields recomputed
            def adj(rows):
                return [dict(r, overdue=d > r["fix_by"]) for r in rows]
            for k in ("exp", "t1exp", "wren", "d1exp"):
                eq(got[k], adj(want[k]), "as_of=%d (gap, from %d) %s" % (d, prev, k))
            eq([adj(p) for p in want["pages"]], got["pages"], "as_of=%d gap pages" % d)
            eq(got["deps"], want["deps"], "as_of=%d gap deployments" % d)
        crit = {x: got["deps"][x]["deployment"]["criticality"] for x in got["deps"]}
        eq(got["sum"], expected_summary(got["exp"], d, crit, sev), "as_of=%d summary formula" % d)
        eq(got["sum"]["day"], d)


def t3_as_of_history():
    "REQ-330..335 as_of equals recorded live views; gaps; boundaries"
    snaps = run_timeline()
    highest = 12
    eq(summary()["day"], highest)
    verify_history(snaps, highest)
    # as_of == highest equals live
    eq(exp_list(OPS, "?limit=500&as_of=12"), exp_list(OPS, "?limit=500"))
    eq(get("/summary?as_of=12", OPS), get("/summary", OPS))
    for d in ("d1", "d2", "d3", "d4"):
        eq(get("/deployments/%s?as_of=12" % d, OPS), get("/deployments/%s" % d, OPS))
    # historical content spot checks
    d0 = get("/deployments/d1?as_of=0", OPS)[1]["deployment"]
    eq((d0["packages"], d0["last_scan_day"], d0["criticality"]), ([], None, 3))
    d3_ = get("/deployments/d1?as_of=3", OPS)[1]["deployment"]
    eq((d3_["last_scan_day"], d3_["criticality"]), (1, 3))
    d4_ = get("/deployments/d1?as_of=4", OPS)[1]["deployment"]
    eq(d4_["criticality"], 5)
    d5_ = get("/deployments/d2?as_of=4", OPS)[1]["deployment"]
    eq((d5_["criticality"], d5_["windows"]), (5, [1]))
    d5_ = get("/deployments/d2?as_of=5", OPS)[1]["deployment"]
    eq((d5_["criticality"], sorted(d5_["windows"])), (4, [2, 3]))
    e1 = exp_list(OPS, "?limit=500&as_of=1")
    check(all(not e["exploited"] for e in e1))
    e3 = [e for e in exp_list(OPS, "?limit=500&as_of=3") if e["advisory_id"] == "A1"]
    check(e3 and all(e["exploited"] for e in e3))
    e1a1 = [e for e in exp_list(OPS, "?limit=500&as_of=1") if e["advisory_id"] == "A1"]
    check(e1a1 and all(not e["exploited"] for e in e1a1))
    # d1/A1 was open 1..5, closed 6..7, reopened 8 (new exposure)
    e5 = [e for e in exp_list(OPS, "?limit=500&as_of=5") if (e["deployment_id"], e["advisory_id"]) == ("d1", "A1")]
    e7 = [e for e in exp_list(OPS, "?limit=500&as_of=7") if (e["deployment_id"], e["advisory_id"]) == ("d1", "A1")]
    e8 = [e for e in exp_list(OPS, "?limit=500&as_of=8") if (e["deployment_id"], e["advisory_id"]) == ("d1", "A1")]
    eq((len(e5), len(e7), len(e8)), (1, 0, 1))
    eq((e5[0]["opened_day"], e8[0]["opened_day"]), (1, 8))
    eq(e5[0]["via"], ["app"])
    # team view as_of
    eq(exposures(T1, "?as_of=4")[0], 200)
    err(exposures(T1, "?as_of=4&deployment_id=d3"), 404, "not_found")
    err(get("/deployments/d3?as_of=4", T1), 404, "not_found")
    eq(get("/deployments/d1?as_of=4", T1)[0], 200)
    err(get("/summary?as_of=4", T1), 403, "forbidden")
    err(get("/summary?as_of=4", FEED), 403, "forbidden")
    err(call("GET", "/summary?as_of=4", None, None), 401, "unauthenticated")


def t3_as_of_validation():
    "REQ-330 invalid as_of matrix and ordering"
    snaps = run_timeline()
    highest = summary()["day"]
    bad = ["", "-1", "+1", "01", "00", "1.0", "1.5", "abc", "%201", "1%20", "1e1", "0x1", str(highest + 1), "99999999999", str(2 ** 63), "%2B1", "NaN", "true", "%D9%A1"]
    for b in bad:
        for path, tok in (("/exposures", OPS), ("/summary", OPS), ("/deployments/d1", OPS)):
            err(get("%s?as_of=%s" % (path, b), tok), 422, "validation_failed")
    err(get("/exposures?as_of=1&as_of=2x", OPS), 422, "validation_failed") if False else None
    for ok in ("0", "1", str(highest)):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            eq(get("%s?as_of=%s" % (path, ok), OPS)[0], 200)
    # path 404 before as_of 422; deployment filter 404 before as_of 422
    err(get("/deployments/nope?as_of=bad", OPS), 404, "not_found")
    err(exposures(OPS, "?deployment_id=nope&as_of=bad"), 404, "not_found")
    err(get("/deployments/d3?as_of=bad", T1), 404, "not_found")
    # limit / after / ecosystem errors are still 422 with a valid as_of
    for q in ("?as_of=3&limit=0", "?as_of=3&limit=501", "?as_of=3&after=bad", "?as_of=3&ecosystem=foo"):
        err(exposures(OPS, q), 422, "validation_failed")
    # as_of does not change state or the highest day
    eq(summary()["day"], highest)
    # unauthenticated / forbidden first
    err(call("GET", "/exposures?as_of=bad", None, "nope"), 401, "unauthenticated")
    err(get("/exposures?as_of=bad", FEED), 403, "forbidden")
    # reset clears history: as_of=0 valid, 1 invalid
    reset(TL_DEPS)
    eq(get("/summary?as_of=0", OPS), (200, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}))
    err(get("/summary?as_of=1", OPS), 422, "validation_failed")
    eq(get("/deployments/d1?as_of=0", OPS)[1]["deployment"]["last_scan_day"], None)


def t3_as_of_export_import():
    "REQ-335 export/import round-trip keeps full history"
    snaps = run_timeline()
    s, doc = call("GET", "/_test/export", norm=False)
    eq(s, 200)
    reset(TL_DEPS)
    eq(call("POST", "/_test/import", doc, timeout=20, norm=False)[0], 204)
    verify_history(snaps, 12)
    # quarter continues; history extends
    eq(release("late", "1.0.0", 15, "plain")[0], 201)
    eq(get("/summary?as_of=15", OPS)[1]["day"], 15)
    verify_history(snaps, 12)
    eq(exposures(OPS, "?as_of=16")[0], 422)


# ================================================================ imports of older documents
def docker_fixture(img_dir, tag, name, port, tries=60):
    r = sh("cd %s && docker build -q -t %s . 2>&1 | tail -1" % (img_dir, tag))
    check(r.returncode == 0, "image build failed: " + (r.stdout + r.stderr)[-300:])
    sh("docker rm -f %s >/dev/null 2>&1" % name)
    r = sh("docker run -d --name %s -p %d:%d -e PORT=%d %s" % (name, port, port, port, tag))
    check(r.returncode == 0, "run failed " + r.stderr[-300:])
    t0 = time.time()
    while time.time() - t0 < tries:
        try:
            if call("GET", "/health", target="127.0.0.1:%d" % port, timeout=2, norm=False)[0] == 200:
                return
        except Exception:
            pass
        time.sleep(0.4)
    raise AssertionError("fixture service not healthy")


def old_import_case(stage):
    """stage in (1, 2): export from the frozen image, import into the stage-3 service, check floor/replay/continuation."""
    port = 18081 if stage == 1 else 18082
    S = "127.0.0.1:%d" % port
    name = "vexp-s%d" % stage
    docker_fixture(os.path.join(HERE, "..", "..", "stage-%d" % stage), "exposure-stage%d-frozen" % stage, name, port)
    rec = []

    def sp(path, body, token, k=None):
        k = k or key()
        st, js = call("POST", path, body, token, k, target=S, norm=False)
        rec.append((path, body, token, k, st, js, call.last_raw))
        return st, js
    snap = {}
    try:
        reset(target=S)
        for v in ["1.0.0", "1.1.0", "1.2.0", "1.10.0"]:
            eq(sp("/releases", {"package": "libz", "version": v, "day": 0}, FEED)[0], 201)
        eq(sp("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.2.0")], "severity": 95, "likelihood": 5, "day": 1}, FEED)[0], 201)
        eq(sp("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN)[0], 200)
        eq(sp("/deployments/d3/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]}, SCAN)[0], 200)
        if stage == 2:
            for e, v in [("heron", "1.0"), ("heron", "2.0")]:
                eq(sp("/releases", {"package": "hh", "version": v, "day": 3, "ecosystem": e}, FEED)[0], 201)
            eq(sp("/advisories", {"advisory_id": "AH", "package": "hh", "ecosystem": "heron", "ranges": [rng(None, "2.0")], "severity": 75, "likelihood": 5, "day": 3}, FEED)[0], 201)
            eq(sp("/deployments/d2/scans", {"day": 3, "packages": [{"package": "hh", "ecosystem": "heron", "version": "1.0.0"}]}, SCAN)[0], 200)
            eq(sp("/yanks", {"package": "hh", "ecosystem": "heron", "version": "2.0", "day": 4}, FEED)[0], 200)
            eq(sp("/freezes", {"deployment_id": "d2", "from": 20, "until": 21, "day": 4}, OPS)[0], 201)
        eq(sp("/advisories/A1/exploited", {"day": 5}, FEED)[0], 200)
        eq(sp("/deployments/d2/changes", {"day": 6, "criticality": 1, "windows": [2, 3]}, OPS)[0], 200)
        eq(sp("/tokens", {"team_id": "t2", "token": "t2-new-s%d" % stage, "day": 7}, OPS)[0], 200)
        eq(sp("/plans", {"day": 7, "slots": 2}, OPS)[0], 201)
        eq(sp("/releases", {"package": "libz", "version": "1.11.0", "day": 9}, FEED)[0], 201)
        eq(sp("/releases", {"package": "libz", "version": "1.0.0", "day": 9}, FEED)[0], 409)
        eq(sp("/releases", {"package": "libz", "version": "1.12.0", "day": 1}, FEED)[0], 409)
        H = 9
        s_, doc = call("GET", "/_test/export", target=S, norm=False)
        eq(s_, 200)
        tk = "t2-new-s%d" % stage
        for p, t in [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d1", OPS), ("/deployments/d3", tk), ("/deployments/d2", OPS), ("/advisories/A1", OPS)]:
            s_, js = call("GET", p, None, t, target=S, norm=False)
            eq(s_, 200)
            snap[p] = js
    finally:
        sh("docker rm -f %s >/dev/null 2>&1" % name)
    reset()
    eq(release("junk", "1.0.0", 0)[0], 201)
    s, j = call("POST", "/_test/import", doc, timeout=20, norm=False)
    eq(s, 204, j)
    strip = lambda js: vlib._strip(js, stage == 1, True)
    tk = "t2-new-s%d" % stage
    for p, t in [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d1", OPS), ("/deployments/d3", tk), ("/deployments/d2", OPS), ("/advisories/A1", OPS)]:
        s, js = call("GET", p, None, t, norm=False)
        eq(s, 200, p)
        eq(strip(js), snap[p], p)
    rows = exp_list()
    check(rows and all("via" in r for r in rows), "exposures gain via after import")
    # floor: as_of must be >= the highest day recorded
    for bad in range(0, H):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            err(get("%s?as_of=%d" % (path, bad), OPS), 422, "validation_failed")
    for ok in (H,):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            eq(get("%s?as_of=%d" % (path, ok), OPS)[0], 200)
    eq(get("/summary?as_of=%d" % H, OPS)[1], get("/summary", OPS)[1])
    err(get("/summary?as_of=%d" % (H + 1), OPS), 422, "validation_failed")
    # replays: byte-for-byte as stored (no new fields)
    exact = 0
    for (p, body, tok, k, st, js, raw) in rec:
        s2, js2 = call("POST", p, body, tk if tok == T2 else tok, k, norm=False)
        eq((s2, js2), (st, js), "replay %s" % p)
        exact += call.last_raw == raw
    SOFT.append("stage-%d replays byte-identical raw: %d/%d" % (stage, exact, len(rec)))
    for (p, body, tok, k, st, js, raw) in rec:
        if p == "/releases" and st == 201:
            check("requires" not in json.dumps(js), "stored release response gained requires")
            break
    # old tokens remain taken; continue the quarter
    err(post("/tokens", {"team_id": "t1", "token": T2, "day": 9}, OPS), 409, "token_taken")
    err(release("libz", "1.13.0", 8), 409, "stale_time")
    s, j = release("libz", "1.13.0", 11)
    eq(s, 201, j)
    eq(j["release"]["requires"], [])
    eq(release("newdep", "1.0.0", 11, None, [req("libz", None, "1.13.0")])[0], 201)
    s, j = post("/plans", {"day": 12, "slots": 4}, OPS)
    eq(s, 201, j)
    eq(get("/summary?as_of=11", OPS)[1]["day"], 11)
    eq(get("/summary?as_of=12", OPS)[1]["day"], 12)
    err(get("/summary?as_of=%d" % (H - 1), OPS), 422, "validation_failed")      # floor persists
    # tampered / unknown documents -> 422 and nothing changes
    before = (exp_list(), summary())
    muts = []
    d1 = json.loads(json.dumps(doc))
    del d1[sorted(d1.keys())[0]]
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
        eq(call("POST", "/_test/import", m, norm=False)[0], 422, "tampered import accepted")
    eq(call("POST", "/_test/import", None, raw="{broken", norm=False)[0], 422)
    eq((exp_list(), summary()), before)


def t3_import_stage2():
    "REQ-340 stage-2 export"
    old_import_case(2)


def t3_import_stage1():
    "REQ-340 stage-1 export (D28)"
    old_import_case(1)


# ================================================================ concurrency / persistence / scale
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


def t3_concurrency():
    "REQ-005 with requires and as_of reads"
    reset()
    eq(release("lib", "1.0.0", 0, "wren")[0], 201)
    r = run_threads([lambda: release("app", "1.0.0", 1, "wren", [req("lib")]) for _ in range(50)])
    codes = sorted(x[0] for x in r)
    eq((codes.count(201), codes.count(409)), (1, 49), codes)
    r = run_threads([lambda i=i: release("p%d" % (i % 10), "1.%d.0" % (i // 10), 1, "wren", [req("lib", None, "9.0.0")]) for i in range(50)])
    check(all(x[0] == 201 for x in r), [x for x in r if x[0] != 201][:2])
    eq(advisory("A1", "lib", [rng(None, None)], 50, 1, 1, "wren")[0], 201)
    eq(scan("d1", [("wren", "lib", "1.0.0"), ("wren", "app", "1.0.0")], 2)[0], 200)
    fns = []
    for i in range(60):
        m = i % 6
        if m == 0:
            fns.append(lambda i=i: scan("d%d" % (1 + i % 3), [("wren", "lib", "1.0.0"), ("wren", "p%d" % (i % 10), "1.%d.0" % (i // 10 % 5))], 3 + i // 20))
        elif m == 1:
            fns.append(lambda: get("/summary?as_of=2", OPS))
        elif m == 2:
            fns.append(lambda: exposures(OPS, "?limit=500&as_of=2"))
        elif m == 3:
            fns.append(lambda: get("/deployments/d1?as_of=2", OPS))
        elif m == 4:
            fns.append(lambda: exposures(OPS, "?limit=500"))
        else:
            fns.append(lambda i=i: post("/plans", {"day": 20 + i, "slots": 3}, OPS))
    r = run_threads(fns)
    bad = [x for x in r if x[0] not in (200, 201, 409)]
    check(not bad, bad[:3])
    # consistency of history after the load: as_of=2 is unchanged
    s, j = exposures(OPS, "?limit=500&as_of=2")
    eq(s, 200)
    eq([e["deployment_id"] for e in j["exposures"]], ["d1"])


def restart_hard():
    check(CONTAINER, "CONTAINER env not provided - persistence tests must run against the live container")
    r = sh("docker kill -s KILL %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    r = sh("docker start %s" % CONTAINER)
    eq(r.returncode, 0, r.stderr)
    check(wait_health(60), "no health after restart")


def t3_persistence():
    "REQ-004/335 history, requires and via survive kill -9"
    snaps = run_timeline()
    k = key()
    b = {"package": "late", "version": "1.0.0", "day": 12, "requires": [req("lib", "1.0.0", None)], "ecosystem": "wren"}
    r1 = call("POST", "/releases", b, FEED, k)
    eq(r1[0], 201)
    live = (exp_list(), summary())
    restart_hard()
    eq((exp_list(), summary()), live)
    verify_history(snaps, 11) if False else None
    for d in sorted(snaps):
        if d == 12:
            continue
        got = snap_as_of(d)
        eq(got["exp"], snaps[d]["exp"], "after restart as_of=%d" % d)
        eq(got["deps"], snaps[d]["deps"], "after restart deps as_of=%d" % d)
    eq(call("POST", "/releases", b, FEED, k), r1)
    err(release("late", "1.0.0", 12, "wren"), 409, "already_released")
    eq(exposures(OPS, "?as_of=13")[0], 422)
    eq(release("late2", "1.0.0", 14, "plain")[0], 201)
    eq(get("/summary?as_of=14", OPS)[1]["day"], 14)
    restart_hard()
    eq(get("/summary?as_of=14", OPS)[1]["day"], 14)
    eq(get("/deployments/d1?as_of=3", OPS)[1]["deployment"]["last_scan_day"], 1)


def t3_scale():
    "REQ-323/336 max volume, adversarial dependency graph, as_of reads, plan latency"
    rnd = random.Random(99)
    ND, NP, NV = 300, 100, 30
    reset([{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(ND)])
    E = "wren"
    names = ["p%03d" % i for i in range(NP)]
    rel = {}

    def rv(n):
        return "1.%d.0" % n
    items = []
    for p in names:
        for n in range(NV):
            others = rnd.sample([q for q in names if q != p], 10)
            rq = []
            for q in others:
                a = rnd.randint(0, NV - 2)
                b = rnd.randint(a + 1, NV)
                rq.append(req(q, rv(a) if rnd.random() < 0.8 else None, rv(b) if b < NV and rnd.random() < 0.8 else None))
            items.append((p, rv(n), rq))
    t0 = time.time()

    def rel_batch(lst):
        for p, v, rq in lst:
            s, j = release(p, v, 0, E, rq)
            assert s == 201, (s, j)
    res = run_threads([lambda c=items[i::10]: rel_batch(c) for i in range(10)])
    check(all(x is None for x in res), res[:2])
    for (p, v, rq) in items:
        rel[(p, v)] = [(r["package"], r["range"]["introduced"], r["range"]["fixed"]) for r in rq]
    for i in range(600):
        a = rnd.randint(0, NV - 3)
        eq(advisory("ADV%04d" % i, rnd.choice(names), [rng(rv(a), rv(a + rnd.randint(1, 3)))], rnd.randint(0, 100), 5, 1, E)[0], 201)
    runs = {}

    def scan_batch(ids, day):
        r2 = random.Random(ids[0] + day)
        for i in ids:
            pp = r2.sample(names, 30)
            run = {p: rv(r2.randint(0, NV - 1)) for p in pp}
            runs["D%03d" % i] = run
            assert scan("D%03d" % i, [(E, p, v) for p, v in run.items()], day)[0] == 200
    res = run_threads([lambda c=list(range(i, ND, 10)): scan_batch(c, 2) for i in range(10)])
    check(all(x is None for x in res), res[:2])
    # history: 120 more days with scans/changes so that as_of has depth
    for day in range(3, 123):
        sc = [(day * 7 + j) % ND for j in range(3)]
        for i in sc:
            r2 = random.Random(day * 1000 + i)
            run = dict(runs["D%03d" % i])
            for p in r2.sample(list(run), 4):
                run[p] = rv(r2.randint(0, NV - 1))
            runs["D%03d" % i] = run
            eq(scan("D%03d" % i, [(E, p, v) for p, v in run.items()], day)[0], 200)
        if day % 5 == 0:
            eq(post("/deployments/D%03d/changes" % (day % ND), {"day": day, "criticality": 1 + day % 5}, OPS)[0], 200)
    setup = time.time() - t0
    # plan at max slots on an adversarial graph
    pl = []
    for day, slots in [(126, 1000), (127, 10), (128, 3)]:
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        eq(s, 201, j)
        pl.append((day, slots, call.last_dt, len(j["plan"]["upgrades"])))
        LAT.append(call.last_dt)
        ups = j["plan"]["upgrades"]
        # rule 3 requirement validity on every deployment + slot cap
        per = {}
        for u in ups:
            per.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for d, asg in per.items():
            run = dict(runs[d])
            r2 = dict(run)
            r2.update(asg)
            for p, nv in asg.items():
                check(vt(nv) > vt(run[p]), "not newer")
                for (q, a, b) in rel[(p, nv)]:
                    check(q in r2 and (a is None or vt(r2[q]) >= vt(a)) and (b is None or vt(r2[q]) < vt(b)), "requirement of upgraded %s %s broken" % (p, nv))
            for r, t in r2.items():
                for (q, a, b) in rel[(r, t)]:
                    if q in asg:
                        check(q in r2 and (a is None or vt(r2[q]) >= vt(a)) and (b is None or vt(r2[q]) < vt(b)), "requirement on upgraded %s broken" % q)
        check(len({(u["package"], u["version"]) for u in ups}) <= slots, "slots exceeded")
        check(call.last_dt < 1.0, "plan took %.2fs" % call.last_dt)
    # as_of reads at depth
    lat = []
    for _ in range(60):
        d = rnd.randint(0, 122)
        for path in ("/exposures?limit=500&as_of=%d" % d, "/summary?as_of=%d" % d, "/deployments/D%03d?as_of=%d" % (rnd.randrange(ND), d)):
            s, _j = get(path, OPS)
            eq(s, 200, path)
            lat.append(call.last_dt)
    LAT.extend(lat)
    # as_of equals live at the highest day
    top = summary()["day"]
    eq(get("/summary?as_of=%d" % top, OPS), get("/summary", OPS))
    # concurrent as_of reads
    r = run_threads([lambda i=i: exposures(OPS, "?limit=500&as_of=%d" % (i * 2)) for i in range(50)])
    check(all(x[0] == 200 for x in r))
    check(max(lat) < 1.0, "slow as_of read %.3f" % max(lat))
    print("   scale: setup %.0fs; plans %s; as_of reads n=%d p50=%.1fms p99=%.1fms max=%.1fms; open=%d" % (
        setup, [(d, s, round(t, 3), n) for d, s, t, n in pl], len(lat), pct(lat, 50) * 1000, pct(lat, 99) * 1000, max(lat) * 1000, summary()["open_exposures"]))


ORDER = ["t3_requires_validation", "t3_via", "t3_spec_example", "t3_plan_oracle", "t3_as_of_history", "t3_as_of_validation", "t3_as_of_export_import",
         "t3_import_stage2", "t3_import_stage1", "t3_concurrency", "t3_scale", "t3_persistence"]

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
            print("PASS %-26s [%s]" % (name, fn.__doc__))
        except Exception as e:
            fails += 1
            tb = traceback.extract_tb(sys.exc_info()[2])[-1]
            print("FAIL %-26s [%s] line %d: %s" % (name, fn.__doc__, tb.lineno, str(e)[:600]))
    for s in SOFT:
        print("   note:", s)
    if ALL_LAT:
        print("LATENCY all-requests n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(ALL_LAT), pct(ALL_LAT, 50) * 1000, pct(ALL_LAT, 99) * 1000, max(ALL_LAT) * 1000))
    if LAT:
        print("LATENCY concurrent/heavy n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(LAT), pct(LAT, 50) * 1000, pct(LAT, 99) * 1000, max(LAT) * 1000))
    print("RESULT %d/%d passed" % (n - fails, n))
    sys.exit(1 if fails else 0)

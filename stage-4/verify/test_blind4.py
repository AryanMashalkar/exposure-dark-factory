"""Blind black-box suite for Exposure stage 4 (HTTP only; written from the spec before reading any implementation).
Run: TARGET=host:port CONTAINER=name python3 test_blind4.py [-k substr]
Regression: regress1.py (NORM=1 NORM3=1 NORM4=1), regress2.py (NORM3=1 NORM4=1), regress3.py (NORM4=1), test_dashboard.py."""
import sys, os, json, random, threading, time, itertools, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vlib import *
import vlib
from regress3 import check, eq, err, exp_list, pct, run_threads, restart_hard, docker_fixture, HERE, SOFT, LAT

ND = {"d1": ("t1", 3), "d2": ("t1", 5), "d3": ("t2", 2)}   # default DEPS: criticality
NOSINCE = object()


# ================================================================ small API helpers
def amend(aid, day, ranges=None, sev=None, tok=FEED, idem="auto"):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if sev is not None:
        b["severity"] = sev
    return post("/advisories/%s/amendments" % aid, b, tok, idem)


def withdraw(aid, day, tok=FEED, idem="auto"):
    return post("/advisories/%s/withdrawal" % aid, {"day": day}, tok, idem)


def exploit(aid, day, since=NOSINCE, tok=FEED, idem="auto"):
    b = {"day": day}
    if since is not NOSINCE:
        b["since"] = since
    return post("/advisories/%s/exploited" % aid, b, tok, idem)


def accept(dep, aid, until, day, tok=OPS, idem="auto"):
    return post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, tok, idem)


def change(dep, day, crit):
    return post("/deployments/%s/changes" % dep, {"day": day, "criticality": crit}, OPS)


def adv_get(aid, tok=OPS):
    s, j = get("/advisories/%s" % aid, tok)
    eq(s, 200, j)
    return j["advisory"]


def q(path, **kw):
    return path + ("?" + "&".join("%s=%s" % (k, v) for k, v in kw.items()) if kw else "")


def rows_at(as_of=None, known=None, tok=OPS, extra="", path="/exposures"):
    parts = ["limit=500"]
    if as_of is not None:
        parts.append("as_of=%d" % as_of)
    if known is not None:
        parts.append("known=%d" % known)
    if extra:
        parts.append(extra)
    s, j = get(path + "?" + "&".join(parts), tok)
    eq(s, 200, j)
    return j["exposures"]


def row(rows, dep, aid):
    for r in rows:
        if r["deployment_id"] == dep and r["advisory_id"] == aid:
            return r
    return None


def vt3(v):
    return tuple(int(x) for x in v.split("."))


def inr(v, r):
    return (r["introduced"] is None or vt3(v) >= vt3(r["introduced"])) and (r["fixed"] is None or vt3(v) < vt3(r["fixed"]))


def days_for(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


# ================================================================ independent timeline / world oracle
class Log:
    def __init__(self):
        self.ents = []
        self.seq = 0
        self.high = 0

    def add(self, day, kind, **kw):
        self.seq += 1
        e = dict(seq=self.seq, day=day, k=kind, **kw)
        self.ents.append(e)
        self.high = max(self.high, day) if kind != "scan" else max(self.high, day if day > self.high else self.high)
        return e

    def cut_for(self, known):
        """seq of the first accepted request with day > known (None: no cut)."""
        for e in self.ents:
            if e["day"] > known:
                return e["seq"]
        return None


def derive(log, d, cut=None, live_high=None):
    """Return (rows, summary) for read day d in the world of requests with seq < cut."""
    ents = [e for e in log.ents if cut is None or e["seq"] < cut]
    tl = sorted([e for e in ents if e["day"] <= d], key=lambda e: (e["day"], e["seq"]))
    runs = {dep: {} for dep in ND}
    adv = {}
    open_since = {}
    for e in tl:
        k = e["k"]
        if k == "scan":
            runs[e["dep"]] = dict(e["pk"])
        elif k == "adv":
            adv[e["aid"]] = {"pkg": e["pkg"], "ranges": e["ranges"], "sev": e["sev"], "wd": False}
        elif k == "amend":
            a = adv[e["aid"]]
            if e["ranges"] is not None:
                a["ranges"] = e["ranges"]
            if e["sev"] is not None:
                a["sev"] = e["sev"]
        elif k == "wd":
            adv[e["aid"]]["wd"] = True
        for dep in runs:
            for aid, a in adv.items():
                h = (not a["wd"]) and a["pkg"] in runs[dep] and any(inr(runs[dep][a["pkg"]], r) for r in a["ranges"])
                key = (dep, aid)
                if h and key not in open_since:
                    open_since[key] = e["day"]
                elif not h and key in open_since:
                    del open_since[key]
    eday = {}
    for e in ents:
        if e["k"] == "expl":
            eday[e["aid"]] = e["since"]
    crit = {dep: ND[dep][1] for dep in ND}
    for e in tl:
        if e["k"] == "chg":
            crit[e["dep"]] = e["crit"]
    out = []
    risk = overdue = expl_open = 0
    for (dep, aid) in sorted(open_since):
        a = adv[aid]
        opened = open_since[(dep, aid)]
        fix_by = opened + days_for(a["sev"])
        acc = [e["until"] for e in ents if e["k"] == "acc" and e["dep"] == dep and e["aid"] == aid and e["day"] <= d <= e["until"]]
        accepted = max(acc) if acc else None
        exploited = aid in eday and eday[aid] <= d
        od = d > fix_by and accepted is None
        w = 0 if accepted is not None else crit[dep] * a["sev"] * (10 if exploited else 1) * (5 if d > fix_by else 1)
        risk += w
        overdue += od
        expl_open += exploited
        out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": "plain", "package": a["pkg"], "version": runs[dep][a["pkg"]], "via": [a["pkg"]],
                    "opened_day": opened, "fix_by": fix_by, "exploited": exploited, "overdue": od, "accepted_until": accepted})
    summ = {"day": d, "open_exposures": len(out), "overdue": overdue, "exploited_open": expl_open, "risk": risk}
    return out, summ


def cmp_rows(got, want, label):
    gk = [{k: r.get(k) for k in want[0].keys()} for r in got] if want else []
    if want:
        eq(gk, want, label)
    else:
        eq(got, [], label)


def compare_world(log, as_of=None, known=None, label=""):
    """Compare live service reads with the oracle for (as_of, known)."""
    live = log.high
    d = live if as_of is None else as_of
    cut = None if known is None else log.cut_for(known)
    rows, summ = derive(log, d, cut)
    got = rows_at(as_of, known)
    cmp_rows(got, rows, "exposures %s as_of=%s known=%s" % (label, as_of, known))
    s, j = get("/summary" + (("?" + "&".join(x for x in (("as_of=%d" % as_of) if as_of is not None else "", ("known=%d" % known) if known is not None else "") if x)) if as_of is not None else ""), OPS)
    eq(s, 200, j)
    eq(j, summ, "summary %s as_of=%s known=%s" % (label, as_of, known))


# ================================================================ random timeline program
PK = ["pa", "pb", "pc"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]


def setup_world(deps=None):
    reset(deps)
    for p in PK:
        for v in VERS:
            eq(release(p, v, 0)[0], 201)
    lg = Log()
    return lg


def rand_ranges(r):
    n = r.randint(1, 2)
    out = []
    for _ in range(n):
        a = r.randint(0, 4)
        b = r.randint(a + 1, 6)
        out.append({"introduced": None if a == 0 and r.random() < .5 else VERS[a], "fixed": None if b == 6 else VERS[b]})
    return out


def run_program(seed, nops=130):
    r = random.Random(seed)
    lg = setup_world()
    aids = []
    wd = set()
    expl = set()
    planned = set()
    H = 0
    cnt = 0
    for step in range(nops):
        op = r.choice(["scan", "scan", "scan", "late", "adv", "adv", "amend", "amend", "wd", "expl", "acc", "chg", "plan", "adv"])
        if r.random() < 0.35:
            H += r.randint(1, 3)
        lg.high = max(lg.high, 0)
        if op in ("scan", "late"):
            dep = r.choice(list(ND))
            day = H if op == "scan" else max(0, H - r.randint(1, 16))
            pk = {}
            for p in r.sample(PK, r.randint(0, 3)):
                pk[p] = r.choice(VERS)
            s, j = scan(dep, [(p, v) for p, v in pk.items()], day)
            if day < H - 14 and H > 14:
                pass
            if day < max(lg.high, 0) - 14:
                eq(s, 409, "late beyond window must be 409 (day=%d high=%d)" % (day, lg.high))
                continue
            eq(s, 200, j)
            lg.add(day, "scan", dep=dep, pk=pk)
            H = max(H, day)
        elif op == "adv":
            cnt += 1
            aid = "A%03d" % cnt
            p = r.choice(PK)
            rg = rand_ranges(r)
            sev = r.choice([10, 39, 40, 69, 70, 89, 90, 100])
            day = max(H, lg.high)
            s, j = advisory(aid, p, rg, sev, 5, day)
            eq(s, 201, j)
            lg.add(day, "adv", aid=aid, pkg=p, ranges=rg, sev=sev)
            aids.append(aid)
            H = day
        elif op == "amend" and aids:
            aid = r.choice(aids)
            day = max(H, lg.high)
            rg = rand_ranges(r) if r.random() < .6 else None
            sev = r.choice([5, 45, 75, 95]) if (rg is None or r.random() < .5) else None
            s, j = amend(aid, day, rg, sev)
            if aid in wd:
                eq(s, 409, j)
                eq(j["error"]["code"], "withdrawn")
                continue
            eq(s, 200, j)
            lg.add(day, "amend", aid=aid, ranges=rg, sev=sev)
            H = day
        elif op == "wd" and aids and r.random() < .5:
            aid = r.choice(aids)
            day = max(H, lg.high)
            s, j = withdraw(aid, day)
            if aid in wd:
                eq(s, 409, j)
                continue
            eq(s, 200, j)
            lg.add(day, "wd", aid=aid)
            wd.add(aid)
            H = day
        elif op == "expl" and aids:
            aid = r.choice(aids)
            if aid in wd or aid in expl:
                continue
            pub = [e for e in lg.ents if e["k"] == "adv" and e["aid"] == aid][0]["day"]
            day = max(H, lg.high)
            since = r.randint(pub, day)
            s, j = exploit(aid, day, since)
            eq(s, 200, j)
            eq(j["advisory"]["exploited_day"], since)
            lg.add(day, "expl", aid=aid, since=since)
            expl.add(aid)
            H = day
        elif op == "acc":
            day = max(H, lg.high)
            cur, _ = derive(lg, lg.high)
            dep = r.choice(list(ND))
            aid = r.choice(aids) if aids else "A999"
            until = day + r.randint(0, 12)
            tok = OPS if dep != "d3" or r.random() < .5 else T2
            s, j = accept(dep, aid, until, day, tok)
            if any(x["deployment_id"] == dep and x["advisory_id"] == aid for x in cur):
                eq(s, 201, j)
                lg.add(day, "acc", dep=dep, aid=aid, until=until)
                H = day
            else:
                eq(s, 409, j)
                eq(j["error"]["code"], "not_exposed")
        elif op == "chg":
            day = max(H, lg.high)
            dep = r.choice(list(ND))
            c = r.randint(1, 5)
            s, j = change(dep, day, c)
            eq(s, 200, j)
            lg.add(day, "chg", dep=dep, crit=c)
            H = day
        elif op == "plan":
            day = max(H, lg.high)
            if day in planned:
                continue
            s, j = post("/plans", {"day": day, "slots": r.randint(0, 6)}, OPS)
            eq(s, 201, j)
            planned.add(day)
            lg.add(day, "plan")
            H = day
    return lg


def verify_program(lg, rnd, n_combo=40, label=""):
    compare_world(lg, None, None, label)
    hi = lg.high
    eq(summary()["day"], hi, "summary day == highest accepted day")
    compare_world(lg, hi, hi, label + " (as_of=known=highest == live)")
    s1 = get("/exposures?limit=500&as_of=%d&known=%d" % (hi, hi), OPS)
    s2 = get("/exposures?limit=500", OPS)
    eq(s1, s2, "as_of=known=highest is the live view")
    combos = set()
    for _ in range(n_combo):
        a = rnd.randint(0, hi)
        k = rnd.randint(a, hi)
        combos.add((a, k))
    for a in (0, hi // 2, hi):
        combos.add((a, None))
        combos.add((a, a))
    for (a, k) in sorted(combos, key=lambda x: (x[0], -1 if x[1] is None else x[1])):
        compare_world(lg, a, k, label)
    # deployments live view: packages = last scan in timeline order, last_scan_day = highest scan day
    scans = {dep: sorted([e for e in lg.ents if e["k"] == "scan" and e["dep"] == dep], key=lambda e: (e["day"], e["seq"])) for dep in ND}
    for dep, sc in scans.items():
        s, j = get("/deployments/" + dep, OPS)
        eq(s, 200, j)
        d = j["deployment"]
        eq(d["last_scan_day"], max([e["day"] for e in sc]) if sc else None, "last_scan_day " + dep)
        want = sorted(sc[-1]["pk"].items()) if sc else []
        eq([(x["package"], x["version"]) for x in d["packages"]], want, "live packages " + dep)


def t4_timeline_oracle():
    "REQ-420..422/430/431/440/441 random timelines vs independent world oracle (live, as_of, known, late scans)"
    for seed in (4001, 4002, 4003, 4004, 4005, 4006):
        lg = run_program(seed)
        n_late = sum(1 for e in lg.ents if e["k"] == "scan" and e["day"] < max([x["day"] for x in lg.ents if x["seq"] < e["seq"]] or [-1]))
        verify_program(lg, random.Random(seed), 40, "seed%d" % seed)
        SOFT.append("timeline seed %d: %d accepted requests, %d late scans, open now %d" % (seed, len(lg.ents), n_late, len(derive(lg, lg.high)[0])))


# ================================================================ scripted semantic matrices
def basic_world():
    reset()
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]:
        eq(release("libz", v, 0)[0], 201)


def t4_amend_withdraw():
    "REQ-401..404 amendments, withdrawals, severity moves fix_by, reopen = new opened_day, 409 withdrawn"
    basic_world()
    s, j = advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 5, 1)
    eq(s, 201, j)
    a = j["advisory"]
    eq((a["amended_day"], a["withdrawn_day"], a["published_day"]), (None, None, 1), "fresh advisory fields")
    eq(scan("d1", [("libz", "1.1.0")], 2)[0], 200)
    r0 = row(rows_at(), "d1", "A1")
    eq((r0["opened_day"], r0["fix_by"], r0["accepted_until"]), (2, 9, None))
    # replay-stable amendment
    eq(advisory("A2", "other", [rng(None, "1.2.0")], 50, 5, 3)[0], 201)
    k = key()
    s, j = amend("A1", 4, None, 50, idem=k)
    eq(s, 200, j)
    adv = j["advisory"]
    eq((adv["severity"], adv["amended_day"], adv["withdrawn_day"], adv["ranges"]), (50, 4, None, [rng("1.0.0", "1.2.0")]))
    eq(post("/advisories/A1/amendments", {"day": 4, "severity": 50}, FEED, k), (200, j), "replay")
    err(post("/advisories/A1/amendments", {"day": 4, "severity": 51}, FEED, k), 409, "idempotency_key_reuse")
    err(post("/advisories/A2/amendments", {"day": 4, "severity": 50}, FEED, k), 409, "idempotency_key_reuse")
    # fix_by moves with severity, per read day
    eq(row(rows_at(), "d1", "A1")["fix_by"], 2 + 90)
    eq(row(rows_at(3), "d1", "A1")["fix_by"], 2 + 7, "as_of before the amendment keeps the old severity")
    eq(row(rows_at(4), "d1", "A1")["fix_by"], 2 + 90)
    eq(row(rows_at(4, 4), "d1", "A1")["fix_by"], 92)
    eq(row(rows_at(3, 4), "d1", "A1")["fix_by"], 9, "known=4 includes the amendment; as_of=3 still reads the severity of day 3")
    # identical amendment accepted; amended_day moves
    s, j = amend("A1", 5, None, 50)
    eq(s, 200, j)
    eq(adv_get("A1")["amended_day"], 5)
    # ranges amendment closes, then reopen = new opened_day
    s, j = amend("A1", 6, [rng("1.2.0", "1.4.0")])
    eq(s, 200, j)
    check(row(rows_at(), "d1", "A1") is None, "uncovered by amendment -> exposure closed")
    eq(row(rows_at(5), "d1", "A1")["opened_day"], 2, "still open as_of 5")
    check(row(rows_at(6), "d1", "A1") is None, "closed as of the amendment day")
    s, j = amend("A1", 8, [rng("1.0.0", "1.2.0")], 95)
    eq(s, 200, j)
    r = row(rows_at(), "d1", "A1")
    eq((r["opened_day"], r["fix_by"]), (8, 15), "reopen is a new exposure")
    eq(row(rows_at(8), "d1", "A1")["opened_day"], 8)
    eq(summary(), {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95})
    # validation matrix
    for body in [{"day": 9}, {}, {"day": 9, "ranges": []}, {"day": 9, "ranges": [rng("1.2.0", "1.2.0")]}, {"day": 9, "ranges": [rng("1.3.0", "1.2.0")]},
                 {"day": 9, "severity": 101}, {"day": 9, "severity": -1}, {"day": 9, "severity": 5.5}, {"day": 9, "severity": True}, {"day": 9, "severity": "5"},
                 {"day": 9, "ranges": [rng("x", None)]}, {"day": 9, "severity": 5, "extra": 1}, {"day": -1, "severity": 5}, {"day": "9", "severity": 5},
                 {"day": 9, "ranges": [rng(None, None)] * 11}, {"day": 9, "ranges": [{"introduced": None}]}]:
        err(post("/advisories/A1/amendments", body, FEED), 422, "validation_failed")
    eq(adv_get("A1")["amended_day"], 8, "invalid amendments change nothing")
    # missing / bad Idempotency-Key
    err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, FEED, None), 422, "validation_failed")
    err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, FEED, ""), 422, "validation_failed")
    err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, FEED, "k" * 201), 422, "validation_failed")
    # roles / ids / ordering
    err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, None, "x1"), 401, "unauthenticated")
    err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, "nope", "x2"), 401, "unauthenticated")
    for t in (OPS, SCAN, T1):
        err(post("/advisories/A1/amendments", {"day": 9, "severity": 5}, t), 403, "forbidden")
        err(post("/advisories/A1/withdrawal", {"day": 9}, t), 403, "forbidden")
    err(post("/advisories/NOPE/amendments", {"day": 9, "severity": 5}, FEED), 404, "not_found")
    err(post("/advisories/NOPE/amendments", {"bad": 1}, FEED), 404, "not_found")        # path id before body
    err(post("/advisories/NOPE/withdrawal", {"day": 9}, FEED), 404, "not_found")
    err(amend("A1", 7, None, 5), 409, "stale_time")       # highest day is 8
    # amending a different-ecosystem package via ecosystem-less body is not allowed to change package
    err(post("/advisories/A1/amendments", {"day": 9, "package": "other", "severity": 5}, FEED), 422, "validation_failed")
    # withdrawal
    err(post("/advisories/A1/withdrawal", {"day": 9, "x": 1}, FEED), 422, "validation_failed")
    err(post("/advisories/A1/withdrawal", {}, FEED), 422, "validation_failed")
    err(post("/advisories/A1/withdrawal", {"day": 9}, FEED, None), 422, "validation_failed")
    k = key()
    s, j = post("/advisories/A1/withdrawal", {"day": 12}, FEED, k)
    eq(s, 200, j)
    eq((j["advisory"]["withdrawn_day"], j["advisory"]["amended_day"]), (12, 8))
    eq(post("/advisories/A1/withdrawal", {"day": 12}, FEED, k), (200, j), "replay of withdrawal")
    check(row(rows_at(), "d1", "A1") is None, "withdrawal closes the exposure")
    eq(row(rows_at(11), "d1", "A1")["opened_day"], 8, "open before the withdrawal day")
    check(row(rows_at(12), "d1", "A1") is None)
    eq(summary()["open_exposures"], 0)
    err(withdraw("A1", 13), 409, "withdrawn")
    err(amend("A1", 13, None, 5), 409, "withdrawn")
    err(exploit("A1", 13), 409, "withdrawn")
    err(exploit("A1", 13, 13), 409, "withdrawn")
    err(amend("A1", 11, None, 5), 409, "stale_time")      # stale_time precedes the state check
    err(accept("d1", "A1", 20, 13), 409, "not_exposed")
    eq(adv_get("A1")["withdrawn_day"], 12)
    eq(get("/advisories/A1", T1)[0], 403)
    # a later scan does not reopen a withdrawn advisory
    eq(scan("d1", [("libz", "1.0.0")], 14)[0], 200)
    check(row(rows_at(), "d1", "A1") is None, "withdrawn advisory exposes nothing")
    # advisory published again under another id: independent
    eq(advisory("A3", "libz", [rng(None, "1.2.0")], 40, 1, 14)[0], 201)
    eq(row(rows_at(), "d1", "A3")["opened_day"], 14)


def t4_exploit_since():
    "REQ-410 exploited since: bounds, 409 order, backdating visible at as_of >= since, invisible in earlier known worlds"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 5)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 6)[0], 200)
    for bad in (-1, 11, 10.5, True, False, "7", [7]):
        err(exploit("A1", 10, bad), 422, "validation_failed")
    err(post("/advisories/A1/exploited", {"day": 10, "since": 7, "x": 1}, FEED), 422, "validation_failed")
    err(exploit("A1", 10, 4), 409, "before_publication")
    eq(adv_get("A1")["exploited_day"], None, "refused flag changes nothing")
    s, j = exploit("A1", 10, 5)             # since == published_day is allowed
    eq(s, 200, j)
    eq(j["advisory"]["exploited_day"], 5)
    err(exploit("A1", 11, 7), 409, "already_exploited")
    err(exploit("A1", 11, 2), 409, "already_exploited")       # already_exploited precedes before_publication
    eq(adv_get("A1")["exploited_day"], 5)
    r = row(rows_at(), "d1", "A1")
    eq((r["exploited"], r["fix_by"]), (True, 6 + 90))
    # backdated: exploited at as_of 5 (before the flag request day 10)
    eq(row(rows_at(6), "d1", "A1")["exploited"], True)
    eq(summary()["risk"], 3 * 50 * 10)
    eq(get("/summary?as_of=6", OPS)[1]["risk"], 3 * 50 * 10)
    eq(get("/summary?as_of=6", OPS)[1]["exploited_open"], 1)
    # known world that predates the flag request (day 10): first accepted request with day > 9 is the flag
    eq(row(rows_at(6, 9), "d1", "A1")["exploited"], False)
    eq(get("/summary?as_of=6&known=9", OPS)[1]["risk"], 3 * 50)
    eq(get("/summary?as_of=6&known=10", OPS)[1]["risk"], 3 * 50 * 10)
    # no since: exploited_day = flag day
    eq(advisory("A2", "libz", [rng(None, "1.2.0")], 50, 5, 11)[0], 201)
    s, j = exploit("A2", 12)
    eq((s, j["advisory"]["exploited_day"]), (200, 12))
    eq(advisory("A3", "libz", [rng(None, "1.2.0")], 50, 5, 12)[0], 201)
    s, j = exploit("A3", 13, 13)             # since == day
    eq((s, j["advisory"]["exploited_day"]), (200, 13))
    eq(advisory("A4", "libz", [rng(None, "1.2.0")], 50, 5, 13)[0], 201)
    s, j = exploit("A4", 14, 0)
    eq(s, 409, j)
    eq(j["error"]["code"], "before_publication")
    for k_ in ("A1", "A2", "A3"):
        eq("amended_day" in adv_get(k_) and "withdrawn_day" in adv_get(k_), True)
    err(exploit("NOPE", 14, 3), 404, "not_found")
    err(post("/advisories/A4/exploited", {"since": 3}, FEED), 422, "validation_failed")
    err(exploit("A4", 13, 3, T1), 403, "forbidden")


def t4_late_scans():
    "REQ-430/431 late scan window edges and retroactive exposure recomputation"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 20)[0], 200)     # opened 20
    eq(release("libz", "1.6.0", 30)[0], 201)            # highest = 30
    eq(summary()["day"], 30)
    err(scan("d1", [("libz", "1.0.0")], 15), 409, "stale_time")
    s, j = scan("d1", [("libz", "1.0.0")], 16)           # highest-14 inclusive
    eq(s, 200, j)
    eq(summary()["day"], 30, "a late scan does not move the highest day")
    eq(scan("d2", [("libz", "1.0.0")], 30)[0], 200)      # equal to highest
    # retroactive opening: d1 scanned vulnerable at day 16 (late) -> exposure opened_day moves earlier
    r = row(rows_at(), "d1", "A1")
    eq(r["opened_day"], 16, "late scan opens the exposure earlier")
    eq(row(rows_at(16), "d1", "A1")["opened_day"], 16)
    check(row(rows_at(15), "d1", "A1") is None)
    eq(get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 20)
    # another late scan older than the live one changes nothing live, but changes as_of between
    s, j = scan("d1", [("libz", "1.5.0")], 18)           # fixed version at 18..20, then 20 reports 1.0.0 again
    eq(s, 200, j)
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "live run-set still the day-20 scan")
    r = row(rows_at(), "d1", "A1")
    eq(r["opened_day"], 20, "split: exposure closed at 18 and re-opened by the day-20 scan")
    eq(row(rows_at(17), "d1", "A1")["opened_day"], 16)
    check(row(rows_at(18), "d1", "A1") is None, "closed between 18 and 19")
    check(row(rows_at(19), "d1", "A1") is None)
    eq(row(rows_at(20), "d1", "A1")["opened_day"], 20)
    # known world: the late scans were accepted after the day-30 release
    eq(row(rows_at(17, 29), "d1", "A1"), None, "known=29 predates the late scans (nothing was scanned before day 20 then)")
    eq(row(rows_at(20, 29), "d1", "A1")["opened_day"], 20)
    eq(row(rows_at(17, 30), "d1", "A1")["opened_day"], 16)
    eq(get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 20)
    # a late scan reporting an unknown release is refused even if the release day is later (D38: existence, not release day)
    err(scan("d1", [("libz", "9.9.9")], 25), 409, "unknown_release")
    eq(release("libz", "1.7.0", 31)[0], 201)
    eq(scan("d1", [("libz", "1.7.0")], 17)[0], 200)      # release day 31 > scan day 17, accepted
    # replay of a late scan still returns the first response after the window has passed
    k = key()
    s, j1 = post("/deployments/d3/scans", {"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, k)
    eq(s, 200, j1)
    eq(release("libz", "1.8.0", 40)[0], 201)
    err(scan("d3", [("libz", "1.0.0")], 20), 409, "stale_time")      # 20 < 40-14
    eq(post("/deployments/d3/scans", {"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, k), (200, j1), "replay before stale_time")
    # other requests keep the strict rule
    err(release("libz", "1.9.0", 39), 409, "stale_time")
    err(post("/plans", {"day": 39, "slots": 1}, OPS), 409, "stale_time")
    err(freeze("d1", 41, 42, 39), 409, "stale_time")
    err(accept("d1", "A1", 45, 39), 409, "stale_time")
    err(change("d1", 39, 2), 409, "stale_time")
    err(exploit("A1", 39), 409, "stale_time")
    # day 0 edge: highest 14 allows day 0
    reset()
    eq(release("libz", "1.0.0", 14)[0], 201)
    eq(scan("d1", [], 0)[0], 200)
    eq(release("libz", "1.1.0", 15)[0], 201)
    err(scan("d1", [], 0), 409, "stale_time")
    eq(scan("d1", [], 1)[0], 200)


def t4_known_validation():
    "REQ-440 known/as_of validation matrix, check order, scope and ignored parameters"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 2)[0], 200)
    eq(scan("d3", [("libz", "1.0.0")], 3)[0], 200)
    eq(release("libz", "1.6.0", 10)[0], 201)
    for path in ("/exposures", "/summary"):
        err(get(path + "?known=5", OPS), 422, "validation_failed")                 # known without as_of
        err(get(path + "?as_of=6&known=5", OPS), 422, "validation_failed")         # known < as_of
        err(get(path + "?as_of=3&known=11", OPS), 422, "validation_failed")        # known > highest
        err(get(path + "?as_of=11&known=11", OPS), 422, "validation_failed")        # as_of > highest
        for bad in ("01", "+5", "-1", "5.0", "1e1", "abc", "", "%205", "5%20", "true", "99999999999"):
            err(get(path + "?as_of=3&known=%s" % bad, OPS), 422, "validation_failed")
        for ok in (3, 4, 9, 10):
            eq(get(path + "?as_of=3&known=%d" % ok, OPS)[0], 200)
        eq(get(path + "?as_of=10&known=10", OPS)[0], 200)
        eq(get(path + "?as_of=0&known=0", OPS)[0], 200)
        eq(get(path + "?as_of=3&known=3&foo=bar", OPS)[0], 200, "unknown query parameters are ignored")
    # deployment_id 404 precedes known 422
    err(get("/exposures?deployment_id=NOPE&as_of=2&known=1", OPS), 404, "not_found")
    err(get("/exposures?deployment_id=d3&as_of=2&known=1", T1), 404, "not_found")
    err(get("/exposures?deployment_id=d1&known=1", T1), 422, "validation_failed")
    # limit / after are validated before as_of / known (all 422 anyway, but a bad limit alone must be 422 with a valid known)
    err(get("/exposures?limit=0&as_of=3&known=5", OPS), 422, "validation_failed")
    err(get("/exposures?limit=501&as_of=3&known=5", OPS), 422, "validation_failed")
    err(get("/exposures?after=bad&as_of=3&known=5", OPS), 422, "validation_failed")
    err(get("/exposures?ecosystem=nope&as_of=3&known=5", OPS), 422, "validation_failed")
    # known on /deployments is ignored (D39)
    s, j = get("/deployments/d1?known=1", OPS)
    eq(s, 200, j)
    eq(get("/deployments/d1", OPS)[1], j)
    # team scope with known
    rows_t1 = rows_at(3, 10, T1)
    check(all(r["deployment_id"] in ("d1", "d2") for r in rows_t1), "team sees only its own deployments")
    eq([r["deployment_id"] for r in rows_at(3, 10, OPS)], ["d1", "d3"])
    eq([r["deployment_id"] for r in rows_t1], ["d1"])
    eq(get("/summary?as_of=3&known=10", T1)[0], 403, "summary is ops only")
    # as_of=known=highest is live
    eq(get("/exposures?as_of=10&known=10&limit=500", OPS), get("/exposures?limit=500", OPS))
    eq(get("/summary?as_of=10&known=10", OPS), get("/summary", OPS))
    # filters still apply with known
    eq(len(rows_at(3, 10, OPS, "ecosystem=wren")), 0)
    eq([r["deployment_id"] for r in rows_at(3, 10, OPS, "deployment_id=d3")], ["d3"])
    s, j = get("/exposures?as_of=3&known=10&limit=1", OPS)
    eq((s, len(j["exposures"]), j["has_more"]), (200, 1, True))
    s, j2 = get("/exposures?as_of=3&known=10&limit=1&after=d1/A1", OPS)
    eq([r["deployment_id"] for r in j2["exposures"]], ["d3"])


def t4_known_worlds():
    "REQ-441 known cuts: late scan invisible before it was accepted, immutable worlds, backdated flags"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 5)[0], 200)
    eq(release("libz", "1.6.0", 20)[0], 201)           # first request with day > 15
    eq(scan("d2", [("libz", "1.0.0")], 10)[0], 200)    # late scan accepted at highest 20
    # live as_of=10 sees d2 exposed; known=15 does not (late scan not yet accepted)
    eq([r["deployment_id"] for r in rows_at(12)], ["d1", "d2"])
    eq([r["deployment_id"] for r in rows_at(12, 15)], ["d1"], "the late scan is invisible to known=15")
    eq([r["deployment_id"] for r in rows_at(12, 19)], ["d1"])
    eq([r["deployment_id"] for r in rows_at(12, 20)], ["d1", "d2"])
    eq(get("/summary?as_of=12&known=15", OPS)[1]["open_exposures"], 1)
    eq(get("/summary?as_of=12&known=20", OPS)[1]["open_exposures"], 2)
    # worlds are immutable: later requests do not change a cut world
    before = (rows_at(12, 15), get("/summary?as_of=12&known=15", OPS)[1], rows_at(5, 5))
    eq(scan("d3", [("libz", "1.0.0")], 8)[0], 200)
    eq(exploit("A1", 30, 11)[0], 200)
    eq(amend("A1", 31, None, 95)[0], 200)
    eq((rows_at(12, 15), get("/summary?as_of=12&known=15", OPS)[1], rows_at(5, 5)), before, "known worlds do not change")
    # flag at day 30 with since 11: invisible to known=29, visible live at as_of >= 11 and for known>=30
    eq(row(rows_at(12, 29), "d1", "A1")["exploited"], False)
    eq(row(rows_at(12, 30), "d1", "A1")["exploited"], True)
    eq(row(rows_at(10), "d1", "A1")["exploited"], False)
    eq(row(rows_at(11), "d1", "A1")["exploited"], True)
    # amendment (day 31): severity read per world
    eq(row(rows_at(12, 30), "d1", "A1")["fix_by"], 5 + 90)
    eq(row(rows_at(12, 31), "d1", "A1")["fix_by"], 5 + 90, "the day-31 amendment is after as_of=12")
    eq(row(rows_at(31, 31), "d1", "A1")["fix_by"], 5 + 7)
    eq(row(rows_at(30), "d1", "A1")["fix_by"], 5 + 90, "as_of 30 predates the amendment day")
    eq(row(rows_at(31), "d1", "A1")["fix_by"], 5 + 7)
    # d3 scanned late at day 8 (accepted after day 31): known=31 includes it
    eq(row(rows_at(12, 31), "d3", "A1")["opened_day"], 8)
    eq(row(rows_at(12, 19), "d3", "A1"), None, "the day-8 late scan was accepted after the day-20 release")


def t4_acceptances():
    "REQ-450/451/452 acceptance matrix and semantics"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 95, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 2)[0], 200)     # opened 2, fix_by 9, weight 3*95
    eq(scan("d3", [("libz", "1.0.0")], 2)[0], 200)
    k = key()
    s, j = post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5}, T1, k)
    eq(s, 201, j)
    eq(j, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 12}})
    eq(post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5}, T1, k), (201, j), "replay")
    err(post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 13, "day": 5}, T1, k), 409, "idempotency_key_reuse")
    eq(summary()["day"], 5, "an acceptance raises the highest day")
    # error matrix
    err(post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1", "until": 12, "day": 5}, T1), 404, "not_found")      # another team's
    err(post("/acceptances", {"deployment_id": "zz", "advisory_id": "A1", "until": 12, "day": 5}, OPS), 404, "not_found")
    err(post("/acceptances", {"deployment_id": "d1", "advisory_id": "NOPE", "until": 12, "day": 5}, OPS), 409, "not_exposed")
    err(post("/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 12, "day": 5}, OPS), 409, "not_exposed")  # no open exposure
    for t in (FEED, SCAN):
        err(post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5}, t), 403, "forbidden")
    err(post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5}, None, "z1"), 401, "unauthenticated")
    err(post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5}, OPS, None), 422, "validation_failed")
    for body in [{"deployment_id": "d1", "advisory_id": "A1", "until": 4, "day": 5}, {"deployment_id": "d1", "advisory_id": "A1", "until": 12},
                 {"deployment_id": "d1", "advisory_id": "A1", "day": 5}, {"advisory_id": "A1", "until": 12, "day": 5}, {"deployment_id": "d1", "until": 12, "day": 5},
                 {"deployment_id": "d1", "advisory_id": "A1", "until": "12", "day": 5}, {"deployment_id": "d1", "advisory_id": "A1", "until": 12.5, "day": 5},
                 {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5, "x": 1}, {"deployment_id": "d 1", "advisory_id": "A1", "until": 12, "day": 5},
                 {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 5}, {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": -1}, []]:
        err(post("/acceptances", body, OPS), 422, "validation_failed")
    err(post("/acceptances", {"deployment_id": "zz", "advisory_id": "A1", "until": 12, "day": 4}, OPS), 409, "stale_time")   # stale precedes state
    err(post("/acceptances", {"deployment_id": "zz", "advisory_id": "A1", "until": 3, "day": 5}, OPS), 422, "validation_failed")   # body precedes state
    # semantics: d1 accepted 5..12 (T1), then 8..20 (ops); d3 accepted 9..9
    eq(accept("d1", "A1", 20, 8)[0], 201)
    eq(accept("d3", "A1", 9, 9)[0], 201)
    eq(release("libz", "1.6.0", 25)[0], 201)            # highest day 25 so that every day below can be read
    r = row(rows_at(4), "d1", "A1")
    eq((r["accepted_until"], r["overdue"], r["opened_day"]), (None, False, 2))
    eq(get("/summary?as_of=4", OPS)[1]["risk"], 3 * 95 + 2 * 95)
    r = row(rows_at(5), "d1", "A1")
    eq(r["accepted_until"], 12)
    s5 = get("/summary?as_of=5", OPS)[1]
    eq((s5["open_exposures"], s5["risk"]), (2, 2 * 95), "the accepted exposure weighs 0 and stays counted open")
    eq(row(rows_at(7), "d1", "A1")["accepted_until"], 12, "second acceptance starts at 8")
    eq(row(rows_at(8), "d1", "A1")["accepted_until"], 20, "highest until among covering acceptances")
    eq(row(rows_at(8), "d3", "A1")["accepted_until"], None)
    # from == until == day: accepted on day 9 only
    r = row(rows_at(9), "d3", "A1")
    eq((r["accepted_until"], r["overdue"], r["fix_by"]), (9, False, 9))
    r = row(rows_at(10), "d3", "A1")
    eq((r["accepted_until"], r["overdue"]), (None, True))
    eq(row(rows_at(9, 9), "d3", "A1")["accepted_until"], 9)
    r = row(rows_at(10), "d1", "A1")
    eq((r["accepted_until"], r["overdue"]), (20, False), "accepted: not overdue past fix_by 9")
    s10 = get("/summary?as_of=10", OPS)[1]
    eq((s10["open_exposures"], s10["overdue"], s10["exploited_open"], s10["risk"]), (2, 1, 0, 2 * 95 * 5), "overdue excludes accepted; d3 weighs x5")
    eq(row(rows_at(20), "d1", "A1")["accepted_until"], 20)
    r = row(rows_at(21), "d1", "A1")
    eq((r["accepted_until"], r["overdue"]), (None, True), "acceptance ran out")
    s21 = get("/summary?as_of=21", OPS)[1]
    eq((s21["overdue"], s21["risk"]), (2, 3 * 95 * 5 + 2 * 95 * 5))
    # still listed live (highest 25), no longer accepted
    eq(row(rows_at(), "d1", "A1")["accepted_until"], None)
    # closure / withdrawal -> not_exposed
    eq(scan("d1", [("libz", "1.5.0")], 26)[0], 200)
    err(accept("d1", "A1", 40, 26), 409, "not_exposed")
    eq(withdraw("A1", 27)[0], 200)
    err(accept("d3", "A1", 40, 27), 409, "not_exposed")

    # feed + team view: team reads accepted_until on its own exposures
    basic_world()
    eq(advisory("B1", "libz", [rng(None, "1.2.0")], 60, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 2)[0], 200)
    eq(accept("d1", "B1", 7, 3, T1)[0], 201)
    eq(row(rows_at(3, tok=T1), "d1", "B1")["accepted_until"], 7)
    eq(get("/exposures?limit=500", T2)[1]["exposures"], [])


def t4_failed_upgrades():
    "REQ-460 plans change nothing; a skipped upgrade is planned again next window"
    basic_world()
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 80, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 2)[0], 200)
    ups = []
    for day in (7, 10, 14):          # d1 windows [0,3]: days 7 (0), 10 (3), 14 (0)
        s, j = post("/plans", {"day": day, "slots": 1}, OPS)
        eq(s, 201, j)
        ups.append(j["plan"]["upgrades"])
    eq(len({json.dumps(u, sort_keys=True) for u in ups}), 1, "the same upgrade is proposed again while the team does not carry it out")
    eq(len(ups[0]), 1)
    eq(ups[0][0]["deployment_id"], "d1")
    eq(get("/deployments/d1", OPS)[1]["deployment"]["packages"][0]["version"], "1.0.0", "a plan changes nothing a deployment runs")
    # the team carries it out
    eq(scan("d1", [("libz", ups[0][0]["version"])], 14)[0], 200)
    s, j = post("/plans", {"day": 17, "slots": 1}, OPS)
    eq((s, j["plan"]["upgrades"]), (201, []))


def t4_plan_accepted():
    "REQ-452 accepted exposures are off the list; rule 4 ignores them"
    reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]}, {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0]},
           {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": [0]}])
    for v in ["1.0.0", "1.5.0"]:
        eq(release("libz", v, 0)[0], 201)
        eq(release("libm", v, 0)[0], 201)
    eq(advisory("A1", "libz", [rng(None, "1.5.0")], 100, 5, 1)[0], 201)
    eq(advisory("A2", "libm", [rng(None, "1.5.0")], 20, 5, 1)[0], 201)
    eq(scan("d1", [("libz", "1.0.0")], 2)[0], 200)       # heavy, will be accepted
    eq(scan("d2", [("libm", "1.0.0")], 2)[0], 200)       # light, not accepted
    eq(accept("d1", "A1", 40, 3)[0], 201)
    s, j = post("/plans", {"day": 7, "slots": 1}, OPS)
    eq(s, 201, j)
    eq([(u["deployment_id"], u["package"]) for u in j["plan"]["upgrades"]], [("d2", "libm")], "accepted exposure is left off, the open one takes the only slot")
    # accepted-only deployment: the plan may stay below slots; a non-accepted one must still be planned with slots left
    s, j = post("/plans", {"day": 14, "slots": 5}, OPS)
    eq(s, 201, j)
    got = {(u["deployment_id"], u["package"]) for u in j["plan"]["upgrades"]}
    check(("d2", "libm") in got, "non-accepted exposure planned")
    check(("d1", "libz") not in got, "accepted exposure not planned")
    # expired acceptance: the exposure is back on the list
    eq(release("libz", "1.6.0", 30)[0], 201)
    s, j = post("/plans", {"day": 42, "slots": 1}, OPS)
    eq(s, 201, j)
    eq([(u["deployment_id"], u["package"]) for u in j["plan"]["upgrades"]], [("d1", "libz")], "acceptance over (until 40): heavy exposure first again")


# ================================================================ import / export
def t4_old_import(stage):
    port = {1: 18081, 2: 18082, 3: 18083}[stage]
    S = "127.0.0.1:%d" % port
    name = "vexp4-s%d" % stage
    docker_fixture(os.path.join(HERE, "..", "..", "stage-%d" % stage), "exposure-stage%d-frozen" % stage, name, port)
    rec = []

    def sp(path, body, token, k=None):
        k = k or key()
        st, js = call("POST", path, body, token, k, target=S, norm=False)
        rec.append((path, body, token, k, st, js, call.last_raw))
        return st, js
    snap = {}
    paths = [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d1", OPS), ("/deployments/d2", OPS), ("/advisories/A1", OPS)]
    asof_paths = []
    try:
        reset(target=S)
        for v in ["1.0.0", "1.1.0", "1.2.0", "1.10.0"]:
            eq(sp("/releases", {"package": "libz", "version": v, "day": 0}, FEED)[0], 201)
        eq(sp("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.2.0")], "severity": 95, "likelihood": 5, "day": 1}, FEED)[0], 201)
        eq(sp("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN)[0], 200)
        eq(sp("/deployments/d3/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, SCAN)[0], 200)
        if stage >= 2:
            for e, v in [("heron", "1.0"), ("heron", "2.0")]:
                eq(sp("/releases", {"package": "hh", "version": v, "day": 3, "ecosystem": e}, FEED)[0], 201)
            eq(sp("/advisories", {"advisory_id": "AH", "package": "hh", "ecosystem": "heron", "ranges": [rng(None, "2.0")], "severity": 75, "likelihood": 5, "day": 3}, FEED)[0], 201)
            eq(sp("/deployments/d2/scans", {"day": 4, "packages": [{"package": "hh", "ecosystem": "heron", "version": "1.0.0"}]}, SCAN)[0], 200)
            eq(sp("/yanks", {"package": "hh", "ecosystem": "heron", "version": "2.0", "day": 4}, FEED)[0], 200)
        if stage >= 3:
            eq(sp("/releases", {"package": "app", "version": "1.0.0", "day": 5, "requires": [{"package": "libz", "range": rng("1.0.0", "1.10.0")}]}, FEED)[0], 201)
            eq(sp("/deployments/d2/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}, {"package": "app", "version": "1.0.0"}]}, SCAN)[0], 200)
        eq(sp("/advisories/A1/exploited", {"day": 6}, FEED)[0], 200)
        eq(sp("/deployments/d2/changes", {"day": 7, "criticality": 1, "windows": [2, 3]}, OPS)[0], 200)
        eq(sp("/tokens", {"team_id": "t2", "token": "t2-new-s%d" % stage, "day": 8}, OPS)[0], 200)
        eq(sp("/plans", {"day": 8, "slots": 2}, OPS)[0], 201)
        eq(sp("/releases", {"package": "libz", "version": "1.11.0", "day": 10}, FEED)[0], 201)
        eq(sp("/releases", {"package": "libz", "version": "1.0.0", "day": 10}, FEED)[0], 409)
        eq(sp("/releases", {"package": "libz", "version": "1.12.0", "day": 2}, FEED)[0], 409)       # stale: stored refusal
        H = 10
        s_, doc = call("GET", "/_test/export", target=S, norm=False)
        eq(s_, 200)
        for p, t in paths:
            s_, js = call("GET", p, None, t, target=S, norm=False)
            eq(s_, 200)
            snap[p] = js
        if stage >= 3:
            for d in range(0, H + 1):
                for pth in ("/exposures?limit=500&as_of=%d" % d, "/summary?as_of=%d" % d, "/deployments/d2?as_of=%d" % d):
                    s_, js = call("GET", pth, None, OPS, target=S, norm=False)
                    eq(s_, 200, pth)
                    snap[pth] = js
                    asof_paths.append(pth)
    finally:
        sh("docker rm -f %s >/dev/null 2>&1" % name)
    reset()
    eq(release("junk", "1.0.0", 0)[0], 201)
    s, j = call("POST", "/_test/import", doc, timeout=30, norm=False)
    eq(s, 204, j)
    strip = lambda js: _drop_new(js, stage)
    for p, t in paths + [(p, OPS) for p in asof_paths]:
        s, js = call("GET", p, None, t, norm=False)
        eq(s, 200, p)
        eq(strip(js), snap[p], "snapshot " + p)
    rows = exp_list()
    check(rows and all(("accepted_until" in r and r["accepted_until"] is None) for r in rows), "exposures gain accepted_until=null")
    a = adv_get("A1")
    eq((a["amended_day"], a["withdrawn_day"]), (None, None), "imported advisories were never amended or withdrawn")
    # floors
    for bad in range(0, H):
        err(scan("d1", [("libz", "1.0.0")], bad), 409, "stale_time")
        for path in ("/exposures", "/summary"):
            err(get("%s?as_of=%d&known=%d" % (path, min(bad, H), bad), OPS), 422, "validation_failed")
    eq(get("/summary?as_of=%d&known=%d" % (H, H), OPS)[0], 200)
    eq(get("/summary?as_of=%d&known=%d" % (H, H), OPS)[1], get("/summary", OPS)[1])
    if stage <= 2:
        for bad in range(0, H):
            err(get("/exposures?as_of=%d" % bad, OPS), 422, "validation_failed")      # stage-3 floor stays
    else:
        for good in range(0, H + 1):
            eq(get("/exposures?as_of=%d" % good, OPS)[0], 200, "stage-3 doc keeps full as_of history")
    # byte-exact replays
    exact = 0
    for (p, body, tok, k, st, js, raw) in rec:
        tk = "t2-new-s%d" % stage if tok == T2 else tok
        s2, js2 = call("POST", p, body, tk, k, norm=False)
        eq((s2, js2), (st, js), "replay %s" % p)
        exact += call.last_raw == raw
    SOFT.append("stage-%d fixture replays byte-identical raw: %d/%d" % (stage, exact, len(rec)))
    # the quarter continues with stage-4 features
    s, j = scan("d1", [("libz", "1.0.0")], H)
    eq(s, 200, j)
    eq(post("/advisories/A1/amendments", {"day": H + 1, "severity": 50}, FEED)[0], 200)
    r = row(rows_at(), "d1", "A1")
    eq(r["fix_by"], r["opened_day"] + 90, "fix_by follows the amended severity")
    eq(accept("d1", "A1", H + 5, H + 1)[0], 201)
    eq(get("/advisories/A1", OPS)[1]["advisory"]["amended_day"], H + 1)
    # a late scan at the floor day is inside both the 14-day window and the import floor
    eq(scan("d1", [("libz", "1.0.0")], H)[0], 200)
    # tampered documents -> 422 and nothing changes
    before = (exp_list(), summary())
    muts = [{"x": 1}, [], {"format": "other", "version": 99}]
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
    for m in muts:
        eq(call("POST", "/_test/import", m, norm=False)[0], 422, "tampered import accepted")
    eq(call("POST", "/_test/import", None, raw="{broken", norm=False)[0], 422)
    eq((exp_list(), summary()), before)


def _drop_new(js, stage):
    """compare an imported read with the frozen service's: drop stage-4 additions (and stage-3/2 ones the old service lacked)."""
    def f(x):
        if isinstance(x, dict):
            out = {}
            for k, v in x.items():
                if k in ("amended_day", "withdrawn_day", "accepted_until"):
                    continue
                if stage <= 2 and (k == "via" or (k == "requires" and v == [])):
                    continue
                if stage == 1 and k == "ecosystem" and v == "plain":
                    continue
                out[k] = f(v)
            return out
        if isinstance(x, list):
            return [f(v) for v in x]
        return x
    return f(js)


def t4_import_stage3():
    "REQ-470 stage-3 export import: byte-exact replays, floors, full as_of history"
    t4_old_import(3)


def t4_import_stage2():
    "REQ-470 stage-2 export import"
    t4_old_import(2)


def t4_import_stage1():
    "REQ-470 stage-1 export import"
    t4_old_import(1)


def t4_roundtrip_persistence():
    "REQ-470/004 stage-4 export/import round trip and kill -9 keep the whole timeline"
    lg = run_program(4101, 110)
    # also an acceptance + replayable keyed requests
    kk = key()
    eq(summary()["day"], lg.high)
    snaps = {}
    combos = [(None, None), (0, None), (lg.high // 2, None), (lg.high, lg.high), (lg.high // 3, lg.high // 2 + lg.high // 3), (lg.high // 2, lg.high)]
    keyed = []
    day = lg.high
    aid = "ZK1"
    s, j = advisory(aid, "pa", [rng(None, "1.3.0")], 70, 3, day)
    eq(s, 201, j)
    lg.add(day, "adv", aid=aid, pkg="pa", ranges=[rng(None, "1.3.0")], sev=70)
    keyed.append(("/advisories/%s/amendments" % aid, {"day": day, "severity": 30}, FEED, kk))
    s, j = post(*keyed[0][:3], idem=kk)
    eq(s, 200, j)
    lg.add(day, "amend", aid=aid, ranges=None, sev=30)
    keyed.append((j, ))

    def snap():
        out = {}
        for (a, k) in combos:
            out[(a, k)] = (rows_at(a, k), get("/summary" + ("?as_of=%d%s" % (a, "&known=%d" % k if k is not None else "") if a is not None else ""), OPS)[1])
        out["dep"] = [get("/deployments/" + d, OPS)[1] for d in ND]
        out["adv"] = [get("/advisories/" + e["aid"], OPS)[1] for e in lg.ents if e["k"] == "adv"]
        return out
    before = snap()
    restart_hard()
    eq(snap(), before, "after kill -9")
    # replay is byte-identical to first response
    s, j2 = post(*keyed[0][:3], idem=kk)
    eq((s, j2), (200, keyed[1][0]), "replay after restart")
    # export -> reset -> import
    s, doc = call("GET", "/_test/export", norm=False)
    eq(s, 200)
    reset()
    s, j3 = call("POST", "/_test/import", doc, timeout=30, norm=False)
    eq(s, 204, j3)
    eq(snap(), before, "after export/import round trip")
    s, j4 = post(*keyed[0][:3], idem=kk)
    eq((s, j4), (200, keyed[1][0]), "replay after import")
    # continue: late scans still land correctly after the round trip
    day = lg.high
    s, j = scan("d1", [("pa", "1.0.0")], max(0, day - 3))
    eq(s, 200, j)
    lg.add(max(0, day - 3), "scan", dep="d1", pk={"pa": "1.0.0"})
    compare_world(lg, None, None, "post-import")
    compare_world(lg, day // 2, day, "post-import known")
    restart_hard()
    compare_world(lg, None, None, "post-import+restart")


# ================================================================ concurrency
def t4_concurrency():
    "REQ-005 50 in flight: racing late scans, amendments, withdrawals and acceptances"
    reset()
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.5.0"]:
        eq(release("libz", v, 0)[0], 201)
    eq(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 1)[0], 201)
    eq(release("libz", "1.6.0", 30)[0], 201)
    # racing late scans of one deployment on different days: the live run-set is the highest-day scan whatever the arrival order
    fns = []
    for i in range(20):
        day = 20 + i % 10
        v = "1.0.0" if day % 2 == 0 else "1.5.0"
        fns.append(lambda day=day, v=v: scan("d1", [("libz", v)], day))
    r = run_threads(fns)
    check(all(x[0] == 200 for x in r), "all racing in-window scans accepted: %s" % [x[0] for x in r])
    s, j = get("/deployments/d1", OPS)
    eq(j["deployment"]["last_scan_day"], 29)
    eq(j["deployment"]["packages"][0]["version"], "1.5.0", "live run-set is the day-29 scan")
    check(row(rows_at(), "d1", "A1") is None)
    # identical keyed request x30: one execution, identical responses
    k = key()
    r = run_threads([lambda: post("/advisories/A1/amendments", {"day": 31, "severity": 95}, FEED, k) for _ in range(30)])
    check(all(x == r[0] for x in r) and r[0][0] == 200, "same key -> same response")
    eq(adv_get("A1")["amended_day"], 31)
    # racing withdrawals: exactly one 200
    r = run_threads([lambda: withdraw("A1", 32) for _ in range(25)])
    eq(sorted(x[0] for x in r), [200] + [409] * 24)
    check(all(x[1]["error"]["code"] == "withdrawn" for x in r if x[0] == 409))
    # racing acceptances on a fresh advisory (distinct keys) all succeed; reads stay consistent
    eq(advisory("A2", "libz", [rng(None, "1.2.0")], 50, 5, 32)[0], 201)
    eq(scan("d2", [("libz", "1.0.0")], 32)[0], 200)
    r = run_threads([lambda i=i: accept("d2", "A2", 40 + i, 32) for i in range(30)])
    check(all(x[0] == 201 for x in r))
    eq(row(rows_at(), "d2", "A2")["accepted_until"], 69)
    # reads during writes
    out = []

    def writer():
        for i in range(30):
            out.append(scan("d3", [("libz", "1.0.0" if i % 2 else "1.5.0")], 32 + (i % 3))[0])

    def reader():
        for _ in range(60):
            s, j = get("/exposures?limit=500&as_of=32&known=32", OPS)
            out.append(s)
    run_threads([writer, reader, reader, reader])
    check(all(x == 200 for x in out), "reads and writes in parallel: %s" % sorted(set(out)))


# ================================================================ scale / first-touch performance
def t4_scale():
    "REQ-442 max volume: first-touch as_of/known reads, late-scan insertion, amendments, plans"
    ND_, NP, NV, NA = 300, 100, 30, 600
    rnd = random.Random(44)
    reset([{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(ND_)])
    names = ["p%03d" % i for i in range(NP)]
    t0 = time.time()
    for p in names:
        for v in range(NV):
            s, j = release(p, "1.%d.0" % v, 0)
            eq(s, 201, j)
    for a in range(NA):
        p = rnd.choice(names)
        lo = rnd.randint(0, NV - 8)
        s, j = advisory("A%04d" % a, p, [rng("1.%d.0" % lo, "1.%d.0" % (lo + rnd.randint(2, 7)))], rnd.choice([30, 60, 80, 95]), 5, 0)
        check(s in (201, 409), (s, j))
    runs = {}
    for i in range(ND_):
        ps = rnd.sample(names, 30)
        runs["D%03d" % i] = {p: "1.%d.0" % rnd.randint(0, NV - 9) for p in ps}
        eq(scan("D%03d" % i, [(p, v) for p, v in runs["D%03d" % i].items()], 4)[0], 200)
    setup1 = time.time() - t0
    lat_w = []
    for day in range(5, 66):
        for i in rnd.sample(range(ND_), 40):
            dep = "D%03d" % i
            for p in rnd.sample(list(runs[dep]), 3):
                runs[dep][p] = "1.%d.0" % rnd.randint(0, NV - 9)
            s, j = scan(dep, [(p, v) for p, v in runs[dep].items()], day)
            eq(s, 200, j)
            lat_w.append(call.last_dt)
        for _ in range(8):                                        # late scans inside the window
            dep = "D%03d" % rnd.randrange(ND_)
            s, j = scan(dep, [(p, v) for p, v in runs[dep].items()], day - rnd.randint(1, 14) if day > 14 else day)
            eq(s, 200, j)
            lat_w.append(call.last_dt)
        if day % 10 == 0:
            for a in rnd.sample(range(NA), 4):
                s, j = amend("A%04d" % a, day, None, rnd.choice([20, 50, 80, 99]))
                check(s in (200, 409), (s, j))
                lat_w.append(call.last_dt)
        if day % 7 == 0:
            s, j = post("/plans", {"day": day, "slots": 50}, OPS)
            eq(s, 201, j)
            lat_w.append(call.last_dt)
            check(call.last_dt < 1.0, "plan took %.2fs" % call.last_dt)
    setup = time.time() - t0
    lat_r = []
    hi = summary()["day"]
    combos = [(rnd.randint(0, hi), None) for _ in range(40)]
    combos += [(a, rnd.randint(a, hi)) for a in [rnd.randint(0, hi) for _ in range(60)]]
    for (a, k) in combos:      # all first touch
        path = "/exposures?limit=500&as_of=%d" % a + ("&known=%d" % k if k is not None else "")
        s, j = get(path, OPS)
        eq(s, 200, path)
        lat_r.append(call.last_dt)
        s, j = get("/summary?as_of=%d" % a + ("&known=%d" % k if k is not None else ""), OPS)
        eq(s, 200)
        lat_r.append(call.last_dt)
    # late scan insertion after cuts exist: insertion must not be slow and cut worlds must stay put
    pinned = get("/summary?as_of=%d&known=%d" % (hi // 2, hi - 20), OPS)[1]
    for _ in range(10):
        dep = "D%03d" % rnd.randrange(ND_)
        s, j = scan(dep, [(p, v) for p, v in runs[dep].items()], hi - 10)
        eq(s, 200, j)
        lat_r.append(call.last_dt)
    eq(get("/summary?as_of=%d&known=%d" % (hi // 2, hi - 20), OPS)[1], pinned, "cut world unchanged by later late scans")
    # concurrent first-touch reads
    cc = [lambda i=i: get("/exposures?limit=500&as_of=%d&known=%d" % (i % (hi - 5), hi - 5 + (i % 5)), OPS) for i in range(50)]
    t1 = time.time()
    r = run_threads(cc)
    check(all(x[0] == 200 for x in r))
    lat_c = [(time.time() - t1) / 1.0]
    LAT.extend(lat_r + lat_w)
    check(max(lat_r) < 1.0, "slow read %.3f" % max(lat_r))
    check(max(lat_w) < 1.0, "slow write %.3f" % max(lat_w))
    SOFT.append("scale: setup %.0fs (first phase %.0fs); open=%d; first-touch reads n=%d p50=%.1fms p99=%.1fms max=%.1fms; writes n=%d p50=%.1fms p99=%.1fms max=%.1fms; 50 concurrent first-touch batch %.2fs" % (
        setup, setup1, summary()["open_exposures"], len(lat_r), pct(lat_r, 50) * 1000, pct(lat_r, 99) * 1000, max(lat_r) * 1000,
        len(lat_w), pct(lat_w, 50) * 1000, pct(lat_w, 99) * 1000, max(lat_w) * 1000, lat_c[0]))


ORDER = ["t4_amend_withdraw", "t4_exploit_since", "t4_late_scans", "t4_known_validation", "t4_known_worlds", "t4_acceptances", "t4_failed_upgrades",
         "t4_plan_accepted", "t4_timeline_oracle", "t4_import_stage3", "t4_import_stage2", "t4_import_stage1", "t4_concurrency", "t4_scale", "t4_roundtrip_persistence"]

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
            print("PASS %-28s [%s]" % (name, fn.__doc__))
        except Exception as e:
            fails += 1
            tb = traceback.extract_tb(sys.exc_info()[2])[-1]
            print("FAIL %-28s [%s] line %d: %s" % (name, fn.__doc__, tb.lineno, str(e)[:700]))
    for s in SOFT:
        print("   note:", s)
    if ALL_LAT:
        print("LATENCY all-requests n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(ALL_LAT), pct(ALL_LAT, 50) * 1000, pct(ALL_LAT, 99) * 1000, max(ALL_LAT) * 1000))
    if LAT:
        print("LATENCY scale/heavy n=%d p50=%.1fms p99=%.1fms max=%.1fms" % (len(LAT), pct(LAT, 50) * 1000, pct(LAT, 99) * 1000, max(LAT) * 1000))
    print("RESULT %d/%d passed" % (n - fails, n))
    sys.exit(1 if fails else 0)

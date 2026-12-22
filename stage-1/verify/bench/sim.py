"""Independent quarter simulator + planner benchmark (verifier-owned, no builder code).
Usage: TARGET=host:port python3 sim.py [--seeds N] [--days D]
Loss = sum over days of weight (spec §11) of exposures holding after that day's plan is carried out.
Compares: service plans vs spec §14 baseline vs a stronger alternative heuristic; checks rules 3/4 on every service plan."""
import sys, os, random, time, zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vlib import *


def inr(v, r):
    return (r["introduced"] is None or vt(v) >= vt(r["introduced"])) and (r["fixed"] is None or vt(v) < vt(r["fixed"]))


def holds(adv, v):
    return any(inr(v, r) for r in adv["ranges"])


def fixby(opened, sev):
    return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"crit": d["criticality"], "win": set(d["windows"]), "run": {}} for d in deps}
        self.rel = {}
        self.adv = {}
        self.exp = {}   # (dep, adv) -> opened_day

    def recompute(self, d, day):
        run = self.deps[d]["run"]
        for a, adv in self.adv.items():
            h = adv["package"] in run and holds(adv, run[adv["package"]])
            k = (d, a)
            if h and k not in self.exp:
                self.exp[k] = day
            elif not h and k in self.exp:
                del self.exp[k]

    def weight(self, d, a, day, opened=None):
        adv = self.adv[a]
        o = self.exp[(d, a)] if opened is None else opened
        w = self.deps[d]["crit"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > fixby(o, adv["severity"]):
            w *= 5
        return w

    def loss_now(self, day):
        return sum(self.weight(d, a, day) for (d, a) in self.exp)

    def closers(self, d, p, day):
        """versions newer than running that close >=1 open exposure of (d,p)"""
        run = self.deps[d]["run"][p]
        exps = [a for (dd, a) in self.exp if dd == d and self.adv[a]["package"] == p]
        out = []
        for v in self.rel.get(p, []):
            if vt(v) > vt(run) and any(not holds(self.adv[a], v) for a in exps):
                out.append(v)
        return out


def plan_baseline(m, day, slots):
    cands = []
    for (d, a) in m.exp:
        if day % 7 not in m.deps[d]["win"]:
            continue
        p = m.adv[a]["package"]
        run = m.deps[d]["run"][p]
        ok = [v for v in sorted(m.rel.get(p, []), key=vt) if vt(v) > vt(run) and not holds(m.adv[a], v)]
        if ok:
            cands.append((-m.weight(d, a, day), d, a, ok[0]))
    cands.sort()
    ups = {}
    for _, d, a, v in cands:
        if len(ups) >= slots:
            break
        p = m.adv[a]["package"]
        if (d, p) not in ups:
            ups[(d, p)] = v
    return ups


def plan_alt(m, day, slots):
    """value of an upgrade = open weight removed - weight of exposures it would open (at day weights, fresh fix-by);
    also prefer versions that do not open new exposures; rank by net value desc."""
    cands = []
    for d, dd in m.deps.items():
        if day % 7 not in dd["win"]:
            continue
        for p, cur in dd["run"].items():
            exps = [a for (x, a) in m.exp if x == d and m.adv[a]["package"] == p]
            if not exps:
                continue
            best = None
            for v in m.rel.get(p, []):
                if vt(v) <= vt(cur):
                    continue
                closed = sum(m.weight(d, a, day) for a in exps if not holds(m.adv[a], v))
                if closed == 0 and all(holds(m.adv[a], v) for a in exps):
                    continue
                opened = 0
                for a, adv in m.adv.items():
                    if adv["package"] == p and holds(adv, v) and (d, a) not in m.exp:
                        opened += dd["crit"] * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1)
                net = closed - opened
                key_ = (-net, vt(v))
                if best is None or key_ < best[0]:
                    best = (key_, v, net)
            if best:
                cands.append((best[0][0], d, p, best[1]))
    cands.sort()
    return {(d, p): v for _, d, p, v in cands[:slots]}


def gen_world(seed, ndeps, npk, nadv, days, slots_rng):
    r = random.Random(seed)
    deps = [{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": r.randint(1, 5), "windows": sorted(r.sample(range(7), r.randint(1, 3)))} for i in range(ndeps)]
    pk = ["pk%02d" % i for i in range(npk)]
    ev = {d: [] for d in range(days)}
    vcount = {p: 0 for p in pk}

    def newver(p):
        vcount[p] += 1
        return "1.%d.0" % vcount[p]
    for p in pk:
        for _ in range(4):
            ev[0].append(("rel", p, newver(p)))
    for d in range(1, days):
        for _ in range(r.randint(0, 3)):
            ev[d].append(("rel", r.choice(pk), None))
    for i in range(nadv):
        d = r.randint(0, days - 1)
        ev[d].append(("adv", "A%04d" % i, r.choice(pk), r.random(), r.choice([10, 30, 45, 60, 75, 85, 95, 100]), r.randint(0, 5) == 0 and r.randint(d, days - 1)))
    return deps, pk, ev, r.randint(*slots_rng), random.Random(seed + 1)


def run(seed, size, days, mode, svc):
    ndeps, npk, nadv, slots_rng = size
    deps, pk, ev, slots, r = gen_world(seed, ndeps, npk, nadv, days, slots_rng)
    m = Model(deps)
    if svc:
        reset(deps)
    vcount = {p: 0 for p in pk}
    errors = 0
    loss = 0
    lat = []
    for day in range(days):
        for e in ev[day]:
            if e[0] == "rel":
                p = e[1]
                if e[2] is None:
                    vs = sorted(m.rel.get(p, []), key=vt)
                    v = "1.%d.0" % (max([vt(x)[1] for x in vs] + [0]) + 1)
                else:
                    v = e[2]
                m.rel.setdefault(p, []).append(v)
                if svc:
                    assert release(p, v, day)[0] == 201
            elif e[0] == "adv":
                _, a, p, _, sev, ex = e
                vs = sorted(m.rel.get(p, []), key=vt)
                if not vs:
                    continue
                rr = random.Random(zlib.crc32(a.encode()))
                lo = rr.randint(0, len(vs) - 1)
                hi = rr.randint(lo, len(vs))
                ranges = [{"introduced": vs[lo] if lo else None, "fixed": vs[hi] if hi < len(vs) else None}]
                ranges = [{"introduced": None if lo == 0 else vs[lo], "fixed": None if hi >= len(vs) else vs[hi]}]
                if ranges[0]["introduced"] and ranges[0]["fixed"] and vt(ranges[0]["introduced"]) >= vt(ranges[0]["fixed"]):
                    ranges = [{"introduced": None, "fixed": ranges[0]["fixed"]}]
                m.adv[a] = {"package": p, "ranges": ranges, "severity": sev, "exploited_day": None}
                if svc:
                    assert advisory(a, p, ranges, sev, 5, day)[0] == 201
                for d in m.deps:
                    m.recompute(d, day)
                if ex:
                    ev[max(ex, day)].append(("exp", a))
            if e[0] == "exp":
                pass
        for e in [x for x in ev[day] if x[0] == "exp"]:
            a = e[1]
            if a in m.adv:
                m.adv[a]["exploited_day"] = day
                if svc:
                    assert post("/advisories/%s/exploited" % a, {"day": day}, FEED)[0] == 200
        # initial scans on day 0 (and a daily scan for a few deployments that deploy on their own)
        if day == 0 or (day > 0 and day % 10 == 0):
            for d in list(m.deps):
                if day == 0:
                    ps = r.sample(pk, min(len(pk), r.randint(1, 8)))
                    m.deps[d]["run"] = {p: sorted(m.rel[p], key=vt)[r.randint(0, len(m.rel[p]) - 1)] for p in ps}
                    m.recompute(d, day)
                    if svc:
                        assert scan(d, [(p, v) for p, v in m.deps[d]["run"].items()], day)[0] == 200
        slots_today = slots
        if svc:
            s, j = post("/plans", {"day": day, "slots": slots_today}, OPS)
            lat.append(call.last_dt)
            assert s == 201, (s, j)
            plan = {(u["deployment_id"], u["package"]): u["version"] for u in j["plan"]["upgrades"]}
            errors += oracle(m, day, slots_today, j["plan"]["upgrades"])
        elif mode == "baseline":
            plan = plan_baseline(m, day, slots_today)
        else:
            plan = plan_alt(m, day, slots_today)
        touched = set()
        for (d, p), v in plan.items():
            m.deps[d]["run"][p] = v
            touched.add(d)
        for d in sorted(touched):
            m.recompute(d, day)
            if svc:
                assert scan(d, [(p, v) for p, v in sorted(m.deps[d]["run"].items())], day)[0] == 200
        loss += m.loss_now(day)
        if svc and day % 15 == 0:
            s = summary()
            if s["open_exposures"] != len(m.exp) or s["day"] != day:
                errors += 1000
            # independent weight oracle for state after carry-out equals summary risk
            if s["risk"] != m.loss_now(day):
                errors += 1000
    return loss, errors, lat


def oracle(m, day, slots, ups):
    err = 0
    seen = set()
    for u in ups:
        d, p, v = u["deployment_id"], u["package"], u["version"]
        k = (d, p)
        if k in seen or day % 7 not in m.deps[d]["win"] or p not in m.deps[d]["run"] or v not in m.rel.get(p, []) or vt(v) <= vt(m.deps[d]["run"][p]):
            err += 1
        seen.add(k)
    if len(ups) > slots:
        err += 1
    if len(ups) < slots:
        for d, dd in m.deps.items():
            if day % 7 not in dd["win"]:
                continue
            for p in dd["run"]:
                if (d, p) not in seen and m.closers(d, p, day):
                    err += 1
    return err


SIZES = [(8, 4, 12, (1, 2)), (15, 6, 30, (2, 3)), (30, 10, 60, (3, 6)), (60, 20, 150, (5, 15)),
         (120, 40, 300, (10, 40)), (300, 100, 600, (20, 60))]


def main():
    nseeds = int(sys.argv[sys.argv.index("--seeds") + 1]) if "--seeds" in sys.argv else 12
    days = int(sys.argv[sys.argv.index("--days") + 1]) if "--days" in sys.argv else 60
    rows = []
    allerr = 0
    lats = []
    for i in range(nseeds):
        size = SIZES[i % len(SIZES)]
        seed = 1000 + i
        t0 = time.time()
        lb, _, _ = run(seed, size, days, "baseline", False)
        la, _, _ = run(seed, size, days, "alt", False)
        ls, e, lat = run(seed, size, days, "svc", True)
        allerr += e
        lats += lat
        rows.append((seed, size[0], size[3], lb, la, ls))
        print("seed %d deps=%d slots=%s baseline=%d alt=%d service=%d oracle_errors=%d (%.0fs)" % (seed, size[0], size[3], lb, la, ls, e, time.time() - t0), flush=True)
    sb = sum(r[3] for r in rows) or 1
    sa = sum(r[4] for r in rows)
    ss = sum(r[5] for r in rows)
    mean_imp = sum((r[3] - r[5]) / max(r[3], 1) * 100 for r in rows) / len(rows)
    print("TOTAL baseline=%d alt=%d service=%d" % (sb, sa, ss))
    print("service vs baseline: %.2f%% lower loss (mean per-seed %.2f%%); alt vs service: %.2f%%; worse-than-baseline seeds=%d; oracle errors=%d" % (
        (sb - ss) / sb * 100, mean_imp, (ss - sa) / max(ss, 1) * 100, sum(1 for r in rows if r[5] > r[3]), allerr))
    if lats:
        lats.sort()
        print("plan latency p50=%.1fms p99=%.1fms max=%.1fms" % (lats[len(lats) // 2] * 1000, lats[int(len(lats) * .99)] * 1000, lats[-1] * 1000))


if __name__ == "__main__":
    main()

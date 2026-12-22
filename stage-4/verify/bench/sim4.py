"""Independent stage-4 quarter simulator (extends the stage-3 one with failed upgrades, severity amendments, withdrawals,
late exploit flags with since, and acceptances)
Independent stage-3 quarter simulator + planner benchmark (verifier-owned; imports only vlib/vorder from verify/).
Usage: TARGET=host:port python3 sim3.py [--seeds N] [--days D]
Loss = sum over days of weight (spec 11) of exposures holding after that day's plan is carried out.
Policies: spec starting policy (baseline: single upgrades, then fewest-upgrade bundle) vs a rule-4-COMPLIANT
stronger alternative (value-ranked bundles, then the baseline walk fills remaining slots) vs the service (HTTP).
Every service plan is checked by an oracle for rule 3 (requirements, slots, windows, freezes, yanks) and rule 4
(no closing set of <=MAXSET upgrades of one deployment fits the remaining slots)."""
import sys, os, random, time, zlib, itertools
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vlib import *
import vorder as vo

ECOS = ["plain", "wren", "heron", "crane"]
MAXSET = 3


def amend(aid, day, ranges, sev):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if sev is not None:
        b["severity"] = sev
    return post("/advisories/%s/amendments" % aid, b, FEED)


def vtext(eco, n):
    if eco == "plain":
        return "1.%d.0" % n
    if eco == "wren":
        return "1.%d.0" % n if n % 2 == 0 else "1.%d.0-rc.1" % n
    if eco == "heron":
        return "1.%d" % n if n % 2 == 0 else "1.%d.post1" % n
    return "1.%d-1" % n if n % 2 == 0 else "1.%d+dfsg" % n


def ckey(eco, v):
    return repr(vo.parse(eco, v))


def inrange(eco, v, r):
    return (r["introduced"] is None or vo.cmp(eco, v, r["introduced"]) >= 0) and (r["fixed"] is None or vo.cmp(eco, v, r["fixed"]) < 0)


def fixby(opened, sev):
    return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"crit": d["criticality"], "win": set(d["windows"]), "run": {}} for d in deps}
        self.rel = {}        # (eco,pkg) -> [versions]
        self.reqs = {}       # (eco,pkg,version text) -> [(pkg, range)]
        self.yanked = set()
        self.frozen = {}
        self.adv = {}
        self.exp = {}
        self.acc = []        # (deployment, advisory, from, until)

    def holds(self, a, v):
        adv = self.adv[a]
        return any(inrange(adv["eco"], v, r) for r in adv["ranges"])

    def recompute(self, d, day):
        run = self.deps[d]["run"]
        for a, adv in self.adv.items():
            k = (d, a)
            h = (not adv.get("wd")) and (adv["eco"], adv["package"]) in run and self.holds(a, run[(adv["eco"], adv["package"])])
            if h and k not in self.exp:
                self.exp[k] = day
            elif not h and k in self.exp:
                del self.exp[k]

    def accepted(self, d, a, day):
        return any(x == d and y == a and f <= day <= u for (x, y, f, u) in self.acc)

    def weight(self, d, a, day):
        if self.accepted(d, a, day):
            return 0
        adv = self.adv[a]
        w = self.deps[d]["crit"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > fixby(self.exp[(d, a)], adv["severity"]):
            w *= 5
        return w

    def loss_now(self, day):
        return sum(self.weight(d, a, day) for (d, a) in self.exp)

    def eligible(self, d, day):
        return day % 7 in self.deps[d]["win"] and not any(f <= day <= u for f, u in self.frozen.get(d, []))

    def usable(self, eco, p, v):
        return not any(e == eco and q == p and vo.cmp(eco, v, y) == 0 for (e, q, y) in self.yanked)

    # ---- rule 3 requirement validity of a deployment's cumulative upgrade set (pkgkey -> version)
    def valid(self, d, ups):
        run = dict(self.deps[d]["run"])
        run.update(ups)
        for (eco, p), v in run.items():
            lst = self.reqs.get((eco, p, v), [])
            for (q, r) in lst:
                if (eco, p) in ups:                      # requirement OF an upgraded package must hold
                    if (eco, q) not in run or not inrange(eco, run[(eco, q)], r):
                        return False
                if (eco, q) in ups:                      # requirement ON an upgraded package must hold
                    if not inrange(eco, run[(eco, q)], r):
                        return False
        return True

    def groups(self, plan):
        g = set()
        for (d, eco, p), v in plan.items():
            g.add((d, eco, p, v) if eco == "plain" else (eco, p, ckey(eco, v)))
        return g

    def newer(self, d, eco, p):
        cur = self.deps[d]["run"][(eco, p)]
        return [v for v in sorted(self.rel.get((eco, p), []), key=vo.sort_key(eco)) if vo.cmp(eco, v, cur) > 0 and self.usable(eco, p, v)]

    def closes(self, d, ups, day):
        """weight of exposures of d closed by the set ups {(eco,p):v}"""
        w = 0
        for (x, a) in self.exp:
            if x != d:
                continue
            adv = self.adv[a]
            k = (adv["eco"], adv["package"])
            if k in ups and not self.holds(a, ups[k]):
                w += self.weight(d, a, day)
        return w

    def sets_for(self, d, plan, slots, day, maxset=MAXSET):
        """all rule-3-valid sets (added on top of plan) of upgrades of deployment d that close >=1 exposure and fit slots.
        yields (ups, newgroups). plan = global {(d,eco,p):v}"""
        have = {(eco, p): v for (x, eco, p), v in plan.items() if x == d}
        cands = [(k, self.newer(d, *k)) for k in self.deps[d]["run"] if k not in have]
        cands = [(k, vs) for k, vs in cands if vs]
        base = self.groups(plan)
        out = []
        for n in range(1, min(maxset, len(cands)) + 1):
            for sub in itertools.combinations(cands, n):
                for vs in itertools.product(*[s[1] for s in sub]):
                    add = {s[0]: v for s, v in zip(sub, vs)}
                    full = dict(have)
                    full.update(add)
                    if not self.valid(d, full):
                        continue
                    if not self.closes(d, add, day):
                        continue
                    ng = set()
                    for (eco, p), v in add.items():
                        ng.add((d, eco, p, v) if eco == "plain" else (eco, p, ckey(eco, v)))
                    if len(base | ng) > slots:
                        continue
                    out.append((add, ng))
        return out


def ranked_exposures(m, day):
    c = []
    for (d, a) in m.exp:
        if m.eligible(d, day) and not m.accepted(d, a, day):
            c.append((-m.weight(d, a, day), d, a))
    c.sort()
    return c


def single_closers(m, d, a, plan, slots):
    adv = m.adv[a]
    eco, p = adv["eco"], adv["package"]
    have = {(e, q): v for (x, e, q), v in plan.items() if x == d}
    if (eco, p) in have:
        return None
    base = m.groups(plan)
    for v in m.newer(d, eco, p):
        if m.holds(a, v):
            continue
        full = dict(have)
        full[(eco, p)] = v
        if not m.valid(d, full):
            continue
        g = (d, eco, p, v) if eco == "plain" else (eco, p, ckey(eco, v))
        if len(base | {g}) <= slots:
            return v
    return None


def plan_baseline(m, day, slots, plan=None, maxset=MAXSET):
    plan = {} if plan is None else dict(plan)
    while True:
        added = False
        for _, d, a in ranked_exposures(m, day):
            adv = m.adv[a]
            v = single_closers(m, d, a, plan, slots)
            if v is not None:
                plan[(d, adv["eco"], adv["package"])] = v
                added = True
                break
        if added:
            continue
        # bundle step: first exposure on the list that some valid set closes; fewest upgrades
        for _, d, a in ranked_exposures(m, day):
            adv = m.adv[a]
            kk = (adv["eco"], adv["package"])
            best = None
            for add, ng in m.sets_for(d, plan, slots, day, maxset):
                if kk in add and not m.holds(a, add[kk]):
                    if best is None or len(add) < len(best):
                        best = add
            if best:
                for (eco, p), v in best.items():
                    plan[(d, eco, p)] = v
                added = True
                break
        if not added:
            return plan


def plan_alt(m, day, slots, maxset=MAXSET):
    plan = {}
    while True:
        best = None
        for d in m.deps:
            if not m.eligible(d, day):
                continue
            for add, ng in m.sets_for(d, plan, slots, day, maxset):
                # value: closed weight minus weight newly opened (listed-in-advisory versions), per new slot, shared groups counted once
                opened = 0
                for (eco, p), v in add.items():
                    for a, adv in m.adv.items():
                        if adv["eco"] == eco and adv["package"] == p and (d, a) not in m.exp and m.holds(a, v):
                            opened += m.deps[d]["crit"] * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1)
                new = len(ng - m.groups(plan))
                val = (m.closes(d, add, day) - opened) / max(new, 0.5)
                key = (val, -len(add), d, sorted(add.items()).__repr__())
                if best is None or key > best[0]:
                    best = (key, d, add)
        if best is None:
            break
        _, d, add = best
        for (eco, p), v in add.items():
            plan[(d, eco, p)] = v
    return plan_baseline(m, day, slots, plan, maxset)    # rule-4 fill


REASONS = []


def oracle(m, day, slots, ups, maxset=MAXSET):
    err = 0
    plan = {}
    for u in ups:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        k = (d, eco, p)
        if (k in plan or not m.eligible(d, day) or (eco, p) not in m.deps[d]["run"] or v not in m.rel.get((eco, p), [])
                or not m.usable(eco, p, v) or vo.cmp(eco, v, m.deps[d]["run"][(eco, p)]) <= 0):
            err += 1
            REASONS.append((day, "rule3-basic", u))
        plan[k] = v
    if len(m.groups(plan)) > slots:
        err += 1
        REASONS.append((day, "slots", len(m.groups(plan)), slots))
    for d in {k[0] for k in plan}:
        full = {(e, p): v for (x, e, p), v in plan.items() if x == d}
        if not m.valid(d, full):
            err += 1
            REASONS.append((day, "requirements", d, full))
    # rule 4: no valid closing set fits the remaining slots
    for d in m.deps:
        if len(m.groups(plan)) >= slots:      # rule 4 binds only a plan that takes fewer than `slots` slots
            break
        if not m.eligible(d, day):
            continue
        sf = m.sets_for(d, plan, slots, day, maxset)
        if sf:
            err += 1
            add0 = sf[0][0]
            REASONS.append((day, "rule4", d, add0, slots, "plan=%r" % (plan,), "run=%r" % (m.deps[d]["run"],),
                            "exp=%r" % ([(a, m.adv[a]["ranges"], m.adv[a]["package"]) for (x, a) in m.exp if x == d],),
                            "reqs=%r" % ({(e, p, v): m.reqs.get((e, p, v)) for (e, p), v in list(m.deps[d]["run"].items()) + list(add0.items())},)))
            break
    return err


def gen_world(seed, ndeps, napps, nlibs, nadv, days, slots_rng):
    r = random.Random(seed)
    deps = [{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": r.randint(1, 5), "windows": sorted(r.sample(range(7), r.randint(1, 3)))} for i in range(ndeps)]
    libs = [(ECOS[i % 4], "lib%02d" % (i // 4)) for i in range(nlibs)]
    apps = [(ECOS[i % 4], "app%02d" % (i // 4)) for i in range(napps)]
    pk = libs + apps
    ev = {d: [] for d in range(days)}
    for p in pk:
        for _ in range(3):
            ev[0].append(("rel", p))
    for d in range(1, days):
        for _ in range(r.randint(0, 3)):
            ev[d].append(("rel", r.choice(pk)))
        if r.random() < 0.1:
            ev[d].append(("yank", r.choice(pk), r.random()))
        if r.random() < 0.1:
            ev[d].append(("freeze", "D%03d" % r.randrange(ndeps), r.randint(0, 8), r.randint(0, 5)))
    for i in range(nadv):
        d = r.randint(0, days - 1)
        ev[d].append(("adv", "A%04d" % i, r.choice(libs + libs + apps), r.random(), r.choice([10, 30, 45, 60, 75, 85, 95, 100]), r.randint(0, 5) == 0 and r.randint(d, days - 1)))
    ra = random.Random(seed + 99)
    for _ in range(nadv // 3):
        ev[ra.randint(1, days - 1)].append(("amendsev", "A%04d" % ra.randrange(nadv), ra.choice([5, 35, 45, 75, 95])))
    for i in range(max(1, nadv // 25)):
        ev[ra.randint(1, days - 1)].append(("wd", "A%04d" % ra.randrange(nadv)))
    for _ in range(max(3, nadv // 4)):
        ev[ra.randint(1, days - 1)].append(("acc", "D%03d" % ra.randrange(ndeps), "A%04d" % ra.randrange(nadv), ra.randint(0, 20)))
    return deps, libs, apps, ev, r.randint(*slots_rng), random.Random(seed + 1)


def run(seed, size, days, mode, svc):
    ndeps, napps, nlibs, nadv, slots_rng, maxset = size
    deps, libs, apps, ev, slots, r = gen_world(seed, ndeps, napps, nlibs, nadv, days, slots_rng)
    pk = libs + apps
    m = Model(deps)
    if svc:
        reset(deps)
    cnt = {p: 0 for p in pk}
    rr0 = random.Random(seed + 7)
    errors, loss, lat = 0, 0, []
    for day in range(days):
        queue = list(ev[day])
        for e in queue:
            kind = e[0]
            if kind == "rel":
                eco, name = e[1]
                cnt[e[1]] += 1
                n = cnt[e[1]]
                v = vtext(eco, n)
                rq = []
                if e[1] in apps:
                    lb = [l for l in libs if l[0] == eco]
                    if lb and rr0.random() < 0.9:
                        l = rr0.choice(lb)
                        lo = rr0.randint(1, 5)
                        hi = lo + rr0.randint(1, 6)
                        rq = [{"package": l[1], "range": {"introduced": vtext(eco, lo) if rr0.random() < .8 else None, "fixed": vtext(eco, hi) if rr0.random() < .8 else None}}]
                m.rel.setdefault(e[1], []).append(v)
                m.reqs[(eco, name, v)] = [(x["package"], x["range"]) for x in rq]
                if svc:
                    assert release(name, v, day, eco, requires=rq)[0] == 201
            elif kind == "yank":
                vs = [v for v in m.rel.get(e[1], []) if m.usable(e[1][0], e[1][1], v)]
                if len(vs) > 2:
                    v = vs[int(e[2] * len(vs)) % len(vs)]
                    m.yanked.add((e[1][0], e[1][1], v))
                    if svc:
                        assert yank(e[1][1], v, day, e[1][0])[0] == 200
            elif kind == "freeze":
                f = day + e[2]
                u = f + e[3]
                m.frozen.setdefault(e[1], []).append((f, u))
                if svc:
                    assert freeze(e[1], f, u, day)[0] == 201
            elif kind == "adv":
                _, a, p, _, sev, ex = e
                vs = sorted(m.rel.get(p, []), key=vo.sort_key(p[0]))
                if not vs:
                    continue
                rr = random.Random(zlib.crc32(a.encode()))
                lo = rr.randint(0, len(vs) - 1)
                hi = rr.randint(lo, len(vs))
                intro = None if lo == 0 else vs[lo]
                fixed = None if hi >= len(vs) else vs[hi]
                if intro and fixed and vo.cmp(p[0], intro, fixed) >= 0:
                    intro = None
                ranges = [{"introduced": intro, "fixed": fixed}]
                m.adv[a] = {"eco": p[0], "package": p[1], "ranges": ranges, "severity": sev, "exploited_day": None, "wd": False, "pub": day}
                if svc:
                    assert advisory(a, p[1], ranges, sev, 5, day, p[0])[0] == 201
                for d in m.deps:
                    m.recompute(d, day)
                if ex:
                    if max(ex, day) != day:
                        ev[max(ex, day)].append(("exp", a))
                    else:
                        queue.append(("exp", a))
        for e in queue:
            if e[0] == "amendsev":
                a = e[1]
                if a in m.adv and not m.adv[a]["wd"]:
                    m.adv[a]["severity"] = e[2]
                    if svc:
                        assert amend(a, day, None, e[2])[0] == 200
            elif e[0] == "wd":
                a = e[1]
                if a in m.adv and not m.adv[a]["wd"]:
                    m.adv[a]["wd"] = True
                    for d in m.deps:
                        m.recompute(d, day)
                    if svc:
                        assert post("/advisories/%s/withdrawal" % a, {"day": day}, FEED)[0] == 200
            elif e[0] == "acc":
                _, d, a, span = e
                ok = a in m.adv and (d, a) in m.exp and not m.adv[a]["wd"]
                if ok:
                    m.acc.append((d, a, day, day + span))
                if svc:
                    s_, j_ = post("/acceptances", {"deployment_id": d, "advisory_id": a, "until": day + span, "day": day}, OPS)
                    if s_ != (201 if ok else 409):
                        errors += 1000
        for e in [x for x in ev[day] if x[0] == "exp"] + [x for x in queue if x[0] == "exp" and x not in ev[day]]:
            a = e[1]
            if a in m.adv and m.adv[a]["exploited_day"] is None and not m.adv[a]["wd"]:
                since = max(m.adv[a]["pub"], day - zlib.crc32(a.encode()) % 7) if zlib.crc32(a.encode()) % 2 else day
                m.adv[a]["exploited_day"] = since
                if svc:
                    assert post("/advisories/%s/exploited" % a, {"day": day, "since": since}, FEED)[0] == 200
        if day == 0:
            for d in list(m.deps):
                ps = r.sample(pk, min(len(pk), r.randint(2, 5)))
                m.deps[d]["run"] = {p: m.rel[p][r.randint(0, len(m.rel[p]) - 1)] for p in ps}
                m.recompute(d, day)
                if svc:
                    assert scan(d, [(p[0], p[1], v) for p, v in m.deps[d]["run"].items()], day)[0] == 200
        if svc:
            s, j = post("/plans", {"day": day, "slots": slots}, OPS)
            lat.append(call.last_dt)
            assert s == 201, (s, j)
            ups_list = j["plan"]["upgrades"]
            errors += oracle(m, day, slots, ups_list, maxset)
            plan = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in ups_list}
        elif mode == "baseline":
            plan = plan_baseline(m, day, slots, None, maxset)
        else:
            plan = plan_alt(m, day, slots, maxset)
        if not svc:
            errors += oracle(m, day, slots, [{"deployment_id": k[0], "ecosystem": k[1], "package": k[2], "version": v} for k, v in plan.items()], maxset)
        touched = set()
        for (d, eco, p), v in plan.items():
            if zlib.crc32(("%d:%s:%d" % (seed, d, day)).encode()) % 100 < 20:     # the team fails to carry out this deployment's upgrades today
                continue
            m.deps[d]["run"][(eco, p)] = v
            touched.add(d)
        for d in sorted(touched):
            m.recompute(d, day)
            if svc:
                assert scan(d, [(k[0], k[1], v) for k, v in sorted(m.deps[d]["run"].items())], day)[0] == 200
        loss += m.loss_now(day)
        if svc and day % 10 == 0:
            s = summary()
            if s["open_exposures"] != len(m.exp) or s["day"] != day or s["risk"] != m.loss_now(day):
                errors += 1000
    return loss, errors, lat


# (deps, apps, libs, advisories, slots range, maxset)  -- includes tight-capacity (1-2 slots) and large-scale cases
SIZES = [(6, 4, 4, 10, (1, 2), 3), (10, 6, 6, 20, (2, 3), 3), (20, 8, 8, 40, (1, 3), 3), (30, 8, 8, 60, (3, 6), 3),
         (60, 12, 12, 120, (4, 10), 2), (120, 16, 16, 240, (8, 30), 2)]


def main():
    nseeds = int(sys.argv[sys.argv.index("--seeds") + 1]) if "--seeds" in sys.argv else 12
    days = int(sys.argv[sys.argv.index("--days") + 1]) if "--days" in sys.argv else 40
    rows, allerr, lats = [], 0, []
    for i in range(nseeds):
        size = SIZES[i % len(SIZES)]
        seed = 4000 + i
        t0 = time.time()
        lb, eb, _ = run(seed, size, days, "baseline", False)
        la, ea, _ = run(seed, size, days, "alt", False)
        print("   policy oracle errors: baseline=%d alt=%d" % (eb, ea), flush=True)
        ls, e, lat = run(seed, size, days, "svc", True)
        allerr += e
        lats += lat
        rows.append((seed, size[0], size[4], lb, la, ls))
        print("seed %d deps=%d slots=%s baseline=%d alt=%d service=%d oracle_errors=%d (%.0fs)" % (seed, size[0], size[4], lb, la, ls, e, time.time() - t0), flush=True)
    sb = sum(r[3] for r in rows) or 1
    sa = sum(r[4] for r in rows)
    ss = sum(r[5] for r in rows)
    mean_imp = sum((r[3] - r[5]) / max(r[3], 1) * 100 for r in rows) / len(rows)
    print("TOTAL baseline=%d alt=%d service=%d" % (sb, sa, ss))
    print("service vs baseline: %.2f%% lower loss (mean per-seed %.2f%%); service vs alt: %.2f%% (positive = alt better); worse-than-baseline seeds=%d; oracle errors=%d" % (
        (sb - ss) / sb * 100, mean_imp, (ss - sa) / max(ss, 1) * 100, sum(1 for r in rows if r[5] > r[3]), allerr))
    for x in REASONS[:int(os.environ.get("WHY", "0"))]:
        print("WHY", x)
    if lats:
        lats.sort()
        print("plan latency p50=%.1fms p99=%.1fms max=%.1fms" % (lats[len(lats) // 2] * 1000, lats[int(len(lats) * .99)] * 1000, lats[-1] * 1000))


if __name__ == "__main__":
    main()

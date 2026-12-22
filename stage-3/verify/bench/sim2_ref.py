"""Independent stage-2 quarter simulator + planner benchmark (verifier-owned; imports only vlib/vorder from verify/).
Usage: TARGET=host:port python3 sim2.py [--seeds N] [--days D]
Loss = sum over days of weight (spec §11) of exposures holding after that day's plan is carried out.
Planners: service (HTTP) vs updated §14 baseline (slot-aware, ecosystems, yanks, freezes) vs a stronger group-value heuristic.
Every service plan is checked against rules 3/4 (slot accounting) by an independent oracle."""
import sys, os, random, time, zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vlib import *
import vorder as vo

ECOS = ["plain", "wren", "heron", "crane"]


def vtext(eco, n):
    if eco == "plain":
        return "1.%d.0" % n
    if eco == "wren":
        return "1.%d.0" % n if n % 2 == 0 else "1.%d.0-rc.1" % n
    if eco == "heron":
        return "1.%d" % n if n % 2 == 0 else "1.%d.post1" % n
    return "1.%d-1" % n if n % 2 == 0 else "1.%d+dfsg" % n


def canon_key(eco, v):
    p = vo.parse(eco, v)
    return repr(p)


def holds(m, a, v):
    adv = m.adv[a]
    eco = adv["eco"]
    for r in adv["ranges"]:
        if (r["introduced"] is None or vo.cmp(eco, v, r["introduced"]) >= 0) and (r["fixed"] is None or vo.cmp(eco, v, r["fixed"]) < 0):
            return True
    return False


def fixby(opened, sev):
    return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"crit": d["criticality"], "win": set(d["windows"]), "run": {}} for d in deps}
        self.rel = {}
        self.yanked = set()      # (eco, pkg, text)
        self.frozen = {}
        self.adv = {}
        self.exp = {}

    def recompute(self, d, day):
        run = self.deps[d]["run"]
        for a, adv in self.adv.items():
            k = (d, a)
            key_ = (adv["eco"], adv["package"])
            h = key_ in run and holds(self, a, run[key_])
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

    def eligible(self, d, day):
        return day % 7 in self.deps[d]["win"] and not any(f <= day <= u for f, u in self.frozen.get(d, []))

    def usable(self, eco, p, v):
        return (eco, p, v) not in self.yanked and not any(e == eco and q == p and vo.cmp(eco, v, y) == 0 for (e, q, y) in self.yanked)


def slots_used(ups):
    g = set()
    for (d, eco, p), v in ups.items():
        g.add((d, eco, p, v) if eco == "plain" else (eco, p, canon_key(eco, v)))
    return g


def plan_baseline(m, day, slots):
    cands = []
    for (d, a) in m.exp:
        if not m.eligible(d, day):
            continue
        adv = m.adv[a]
        cands.append((-m.weight(d, a, day), d, a))
    cands.sort()
    ups = {}
    groups = set()
    for _, d, a in cands:
        adv = m.adv[a]
        eco, p = adv["eco"], adv["package"]
        if (d, eco, p) in ups:
            continue
        run = m.deps[d]["run"][(eco, p)]
        vs = sorted([v for v in m.rel.get((eco, p), []) if vo.cmp(eco, v, run) > 0 and m.usable(eco, p, v) and not holds(m, a, v)], key=vo.sort_key(eco))
        for v in vs:
            g = (d, eco, p, v) if eco == "plain" else (eco, p, canon_key(eco, v))
            if g in groups or len(groups) < slots:
                ups[(d, eco, p)] = v
                groups.add(g)
                break
    return ups


def plan_alt(m, day, slots):
    # net value of moving (d, eco, p) to v: weight closed - weight newly opened
    pairs = {}
    for d in m.deps:
        if not m.eligible(d, day):
            continue
        for (eco, p), cur in m.deps[d]["run"].items():
            exps = [a for (x, a) in m.exp if x == d and m.adv[a]["eco"] == eco and m.adv[a]["package"] == p]
            if not exps:
                continue
            opts = {}
            for v in m.rel.get((eco, p), []):
                if vo.cmp(eco, v, cur) <= 0 or not m.usable(eco, p, v):
                    continue
                closed = sum(m.weight(d, a, day) for a in exps if not holds(m, a, v))
                if closed <= 0:
                    continue
                opened = 0
                for a, adv in m.adv.items():
                    if adv["eco"] == eco and adv["package"] == p and (d, a) not in m.exp and holds(m, a, v):
                        opened += m.deps[d]["crit"] * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1)
                opts[v] = closed - opened
            if opts:
                pairs[(d, eco, p)] = opts
    ups, groups = {}, set()
    while len(groups) < slots:
        best = None
        gv = {}
        for (d, eco, p), opts in pairs.items():
            if (d, eco, p) in ups:
                continue
            for v, net in opts.items():
                g = (d, eco, p, v) if eco == "plain" else (eco, p, canon_key(eco, v))
                gv.setdefault(g, [0, []])
                gv[g][0] += net
                gv[g][1].append((d, eco, p, v))
        if not gv:
            break
        g = max(gv, key=lambda k: (gv[k][0], str(k)))
        for (d, eco, p, v) in gv[g][1]:
            ups[(d, eco, p)] = v
        groups.add(g)
    # free riders into existing groups
    for (d, eco, p), opts in pairs.items():
        if (d, eco, p) in ups or eco == "plain":
            continue
        for v, net in sorted(opts.items(), key=lambda kv: -kv[1]):
            if net >= 0 and (eco, p, canon_key(eco, v)) in groups:
                ups[(d, eco, p)] = v
                break
    return ups


def oracle(m, day, slots, ups):
    err = 0
    seen = set()
    for u in ups:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        k = (d, eco, p)
        if (k in seen or not m.eligible(d, day) or (eco, p) not in m.deps[d]["run"] or v not in m.rel.get((eco, p), [])
                or not m.usable(eco, p, v) or vo.cmp(eco, v, m.deps[d]["run"][(eco, p)]) <= 0):
            err += 1
        seen.add(k)
    used = len(slots_used({(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in ups}))
    if used > slots:
        err += 1
    if used < slots:
        for d, dd in m.deps.items():
            if not m.eligible(d, day):
                continue
            for (eco, p), cur in dd["run"].items():
                if (d, eco, p) in seen:
                    continue
                exps = [a for (x, a) in m.exp if x == d and m.adv[a]["eco"] == eco and m.adv[a]["package"] == p]
                for v in m.rel.get((eco, p), []):
                    if exps and vo.cmp(eco, v, cur) > 0 and m.usable(eco, p, v) and any(not holds(m, a, v) for a in exps):
                        err += 1
                        break
    return err


def gen_world(seed, ndeps, npk, nadv, days, slots_rng):
    r = random.Random(seed)
    deps = [{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": r.randint(1, 5), "windows": sorted(r.sample(range(7), r.randint(1, 3)))} for i in range(ndeps)]
    pk = [(ECOS[i % 4], "pk%02d" % (i // 4)) for i in range(npk)]
    ev = {d: [] for d in range(days)}
    for p in pk:
        for _ in range(4):
            ev[0].append(("rel", p))
    for d in range(1, days):
        for _ in range(r.randint(0, 3)):
            ev[d].append(("rel", r.choice(pk)))
        if r.random() < 0.15:
            ev[d].append(("yank", r.choice(pk), r.random()))
        if r.random() < 0.15:
            ev[d].append(("freeze", "D%03d" % r.randrange(ndeps), r.randint(0, 8), r.randint(0, 5)))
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
    cnt = {p: 0 for p in pk}
    errors, loss, lat = 0, 0, []
    for day in range(days):
        queue = list(ev[day])
        for e in queue:
            kind = e[0]
            if kind == "rel":
                eco, name = e[1]
                cnt[e[1]] += 1
                v = vtext(eco, cnt[e[1]])
                m.rel.setdefault(e[1], []).append(v)
                if svc:
                    assert release(name, v, day, eco)[0] == 201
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
                m.adv[a] = {"eco": p[0], "package": p[1], "ranges": ranges, "severity": sev, "exploited_day": None}
                if svc:
                    assert advisory(a, p[1], ranges, sev, 5, day, p[0])[0] == 201
                for d in m.deps:
                    m.recompute(d, day)
                if ex:
                    ev[max(ex, day)].append(("exp", a)) if max(ex, day) != day else queue.append(("exp", a))
        for e in [x for x in ev[day] if x[0] == "exp"] + [x for x in queue if x[0] == "exp" and x not in ev[day]]:
            a = e[1]
            if a in m.adv and m.adv[a]["exploited_day"] is None:
                m.adv[a]["exploited_day"] = day
                if svc:
                    assert post("/advisories/%s/exploited" % a, {"day": day}, FEED)[0] == 200
        if day == 0:
            for d in list(m.deps):
                ps = r.sample(pk, min(len(pk), r.randint(1, 8)))
                m.deps[d]["run"] = {p: m.rel[p][r.randint(0, len(m.rel[p]) - 1)] for p in ps}
                m.recompute(d, day)
                if svc:
                    assert scan(d, [(p[0], p[1], v) for p, v in m.deps[d]["run"].items()], day)[0] == 200
        if svc:
            s, j = post("/plans", {"day": day, "slots": slots}, OPS)
            lat.append(call.last_dt)
            assert s == 201, (s, j)
            ups_list = j["plan"]["upgrades"]
            errors += oracle(m, day, slots, ups_list)
            plan = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in ups_list}
        elif mode == "baseline":
            plan = plan_baseline(m, day, slots)
        else:
            plan = plan_alt(m, day, slots)
        if not svc:
            errors += oracle(m, day, slots, [{"deployment_id": k[0], "ecosystem": k[1], "package": k[2], "version": v} for k, v in plan.items()])
        touched = set()
        for (d, eco, p), v in plan.items():
            m.deps[d]["run"][(eco, p)] = v
            touched.add(d)
        for d in sorted(touched):
            m.recompute(d, day)
            if svc:
                assert scan(d, [(k[0], k[1], v) for k, v in sorted(m.deps[d]["run"].items())], day)[0] == 200
        loss += m.loss_now(day)
        if svc and day % 15 == 0:
            s = summary()
            if s["open_exposures"] != len(m.exp) or s["day"] != day or s["risk"] != m.loss_now(day):
                errors += 1000
    return loss, errors, lat


SIZES = [(8, 8, 12, (1, 2)), (15, 12, 30, (2, 3)), (30, 16, 60, (3, 6)), (60, 24, 150, (5, 15)), (120, 40, 300, (10, 40)), (300, 100, 600, (20, 60))]


def main():
    nseeds = int(sys.argv[sys.argv.index("--seeds") + 1]) if "--seeds" in sys.argv else 12
    days = int(sys.argv[sys.argv.index("--days") + 1]) if "--days" in sys.argv else 60
    rows, allerr, lats = [], 0, []
    for i in range(nseeds):
        size = SIZES[i % len(SIZES)]
        seed = 2000 + i
        t0 = time.time()
        lb, eb, _ = run(seed, size, days, "baseline", False)
        la, ea, _ = run(seed, size, days, "alt", False)
        print("   policy oracle errors: baseline=%d alt=%d" % (eb, ea))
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
    print("service vs baseline: %.2f%% lower loss (mean per-seed %.2f%%); service vs alt: %.2f%% (positive = alt better); worse-than-baseline seeds=%d; oracle errors=%d" % (
        (sb - ss) / sb * 100, mean_imp, (ss - sa) / max(ss, 1) * 100, sum(1 for r in rows if r[5] > r[3]), allerr))
    if lats:
        lats.sort()
        print("plan latency p50=%.1fms p99=%.1fms max=%.1fms" % (lats[len(lats) // 2] * 1000, lats[int(len(lats) * .99)] * 1000, lats[-1] * 1000))


if __name__ == "__main__":
    main()

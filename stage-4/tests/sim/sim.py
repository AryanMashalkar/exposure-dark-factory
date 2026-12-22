"""Fleet generator, independent rule-3/rule-4 oracle and quarter simulator (stage 4).

    PYTHONPATH=src python tests/sim/sim.py [--seeds 30] [--days 60]

The oracle brute-forces rule 4 by enumerating every assignment of the
packages of a deployment, so it shares no search code with the planner. The
benchmark compares the shipped planner with the spec's starting policy
(section 14 with the stage-3 changes), which is a floor to beat. Only plans that
satisfy rules 3 and 4 are valid; every simulated plan is checked.
"""
from __future__ import annotations

import itertools
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from exposure import planner as P            # noqa: E402
from exposure.state import State, sla_days   # noqa: E402
from exposure.versions import parse          # noqa: E402

ECOS = ("plain", "wren")


# ------------------------------------------------------------------ oracle
def final_ok(st, did, F):
    """Rule 3 requirement check for assignment F: {pk: key} of upgrades of one deployment."""
    R = st.deps[did].pkeys

    def fin(pk):
        return F.get(pk, R.get(pk))

    for x, kx in F.items():
        for (y, lo, hi) in st.req.get((x, kx), ()):
            fy = fin(y)
            if y not in R or not ((lo is None or fy >= lo) and (hi is None or fy < hi)):
                return False
    for x, kx in R.items():
        if x in F:
            continue
        for (y, lo, hi) in st.req.get((x, kx), ()):
            if y in F and not ((lo is None or F[y] >= lo) and (hi is None or F[y] < hi)):
                return False
    return True


def parse_plan(st, plan):
    out = {}
    for u in plan:
        pk = (u["ecosystem"], u["package"])
        out.setdefault(u["deployment_id"], {})[pk] = parse(u["ecosystem"], u["version"])
    return out


def slots_of(plan_U):
    groups = set()
    n = 0
    for did, F in plan_U.items():
        for pk, k in F.items():
            if pk[0] == "plain":
                n += 1
            else:
                groups.add((pk, k))
    return n + len(groups)


def check_rule3(st, day, slots, plan):
    U = parse_plan(st, plan)
    seen = set()
    for u in plan:
        key = (u["deployment_id"], u["ecosystem"], u["package"])
        assert key not in seen, "two upgrades of one deployment package"
        seen.add(key)
    for did, F in U.items():
        dep = st.deps[did]
        assert (day % 7) in dep.wset and not st.frozen(did, day), "window/freeze"
        for pk, k in F.items():
            assert pk in dep.pkeys, "package not run"
            assert k > dep.pkeys[pk], "not newer"
            assert (pk, k) in st.rel_text and (pk, k) not in st.yanked, "not released / yanked"
        assert final_ok(st, did, F), "requirements broken in %s" % did
    assert slots_of(U) <= slots, "too many slots"
    return U


def closes(st, did, pk, k, day):
    # exposures accepted on the plan's day do not count (stage 4, REQ-452)
    return [aid for aid in st.exp_keys[did] if st.advs[aid].pk == pk and not st.advs[aid].contains(k)
            and st.acc_until(did, aid, day) is None]


def check_rule4(st, day, slots, plan):
    """No (deployment, set) fits the remaining slots and closes an open exposure."""
    U = check_rule3(st, day, slots, plan)
    used = slots_of(U)
    if used >= slots:
        return
    groups = {(pk, k) for F in U.values() for pk, k in F.items() if pk[0] != "plain"}
    for did in st.dep_order:
        dep = st.deps[did]
        if (day % 7) not in dep.wset or st.frozen(did, day) or not dep.pkeys:
            continue
        F0 = U.get(did, {})
        free = [pk for pk in sorted(dep.pkeys) if pk not in F0]
        opts = []
        for pk in free:
            vs = [k for k in st.releases.get(pk, ()) if k > dep.pkeys[pk] and (pk, k) not in st.yanked]
            opts.append([None] + vs)
        for combo in itertools.product(*opts):
            S = {pk: k for pk, k in zip(free, combo) if k is not None}
            if not S:
                continue
            F = dict(F0)
            F.update(S)
            if not final_ok(st, did, F):
                continue
            cost = sum(1 for pk, k in S.items() if pk[0] == "plain" or (pk, k) not in groups)
            if cost > slots - used:
                continue
            if any(closes(st, did, pk, k, day) for pk, k in S.items()):
                raise AssertionError("rule 4 violated: %s could add %s" % (did, S))


# ------------------------------------------------------------------ generator
def rng_ver(eco, a, b, c):
    return "%d.%d.%d" % (a, b, c)


class Fleet:
    def __init__(self, seed, ndep=8, npkg=5, nver=4, with_req=True):
        r = self.r = random.Random(seed)
        self.deps = ["d%02d" % i for i in range(ndep)]
        reset = {"teams": [{"team_id": "t", "token": "t"}],
                 "deployments": [{"deployment_id": d, "team_id": "t", "criticality": r.randint(1, 5),
                                  "windows": sorted(r.sample(range(7), r.randint(2, 5)))} for d in self.deps],
                 "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
        self.st = State(reset)
        self.pk = [(r.choice(ECOS), "p%d" % i) for i in range(npkg)]
        self.vers = {}
        self.with_req = with_req
        self.day = 0
        for pk in self.pk:
            self.vers[pk] = []
            for j in range(nver):
                self.release(pk)
        self.aid = 0

    def release(self, pk):
        r = self.r
        n = len(self.vers[pk])
        text = "1.%d.0" % n
        reqs = []
        if self.with_req and r.random() < 0.45:
            others = [q for q in self.pk if q != pk and q[0] == pk[0]]
            for q in r.sample(others, min(len(others), r.randint(1, 2))):
                m = max(1, len(self.vers.get(q, [])) or 1)
                lo = r.choice([None, "1.%d.0" % r.randint(0, m)])
                hi = r.choice([None, "1.%d.0" % r.randint(0, m + 1)])
                if lo and hi and parse(pk[0], lo) >= parse(pk[0], hi):
                    hi = None
                reqs.append({"package": q[1], "range": {"introduced": lo, "fixed": hi}})
        self.vers[pk].append(text)
        self.st.apply({"k": "release", "day": self.day, "ecosystem": pk[0], "package": pk[1],
                       "version": text, "requires": reqs})

    def advisory(self):
        r = self.r
        pk = r.choice(self.pk)
        m = len(self.vers[pk])
        lo = r.choice([None, "1.%d.0" % r.randint(0, m - 1)])
        hi = r.choice([None, "1.%d.0" % r.randint(1, m)])
        if lo and hi and parse(pk[0], lo) >= parse(pk[0], hi):
            hi = None
        self.aid += 1
        self.st.apply({"k": "advisory", "day": self.day, "advisory_id": "A%03d" % self.aid,
                       "ecosystem": pk[0], "package": pk[1], "severity": r.choice([30, 60, 80, 95]),
                       "likelihood": 100, "ranges": [{"introduced": lo, "fixed": hi}]})

    def scan(self, did, pkgs):
        self.st.apply({"k": "scan", "day": self.day, "deployment_id": did,
                       "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(pkgs.items())]})

    def scan_at(self, did, pkgs, day):
        self.st.apply({"k": "scan", "day": day, "deployment_id": did,
                       "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(pkgs.items())]})

    def random_scan(self, did):
        r = self.r
        chosen = r.sample(self.pk, r.randint(2, min(5, len(self.pk))))
        self.scan(did, {pk: r.choice(self.vers[pk]) for pk in chosen})


def random_fleet(seed, **kw):
    f = Fleet(seed, **kw)
    r = f.r
    for _ in range(r.randint(4, 10)):
        f.advisory()
    for d in f.deps:
        f.random_scan(d)
    f.day = 1
    return f


# ------------------------------------------------------------------ baseline
def weight_on(st, did, aid, day):
    if st.acc_until(did, aid, day) is not None:
        return 0                                  # accepted on that day: weight 0 (REQ-422)
    e = st.exposures[did][aid]
    adv = st.advs[aid]
    w = st.deps[did].criticality * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= day:
        w *= 10
    if day > e.fix_by:
        w *= 5
    return w


def baseline_plan(st, day, slots):
    """Spec starting policy: rank by weight; oldest valid closing version; bundles when stuck."""
    ctx = P.Ctx(st, day, slots)
    elig = [d for d in st.dep_order if (day % 7) in st.deps[d].wset and not st.frozen(d, day)
            and st.deps[d].pkeys]
    lst = sorted(((-weight_on(st, d, a, day), d, a) for d in elig for a in st.exp_keys[d]
                  if st.acc_until(d, a, day) is None))

    def closed(did, aid):
        pk = st.advs[aid].pk
        k = ctx.U.get(did, {}).get(pk)
        return k is not None and not st.advs[aid].contains(k)

    def put(did, S):
        for pk, k in S.items():
            ctx.U.setdefault(did, {})[pk] = k
            if pk[0] == "plain":
                ctx.used += 1
            else:
                g = ctx.groups.setdefault(pk, set())
                if k not in g:
                    g.add(k)
                    ctx.used += 1

    def cost_of(S):
        return sum(1 for pk, k in S.items() if pk[0] == "plain" or k not in ctx.groups.get(pk, ()))

    while ctx.used < slots:
        added = False
        for _w, did, aid in lst:
            adv = st.advs[aid]
            pk = adv.pk
            if pk in ctx.U.get(did, {}):
                continue
            s = P.Search(ctx, did)
            rk = st.deps[did].pkeys[pk]
            for k in st.releases.get(pk, ()):
                if k <= rk or (pk, k) in st.yanked or adv.contains(k):
                    continue
                S = {pk: k}
                if cost_of(S) > ctx.remaining:
                    continue
                if s.violation({pk: (ctx.ix.rank(pk)[k], ctx.ix.rreqs(pk, k))}) is None:
                    put(did, S)
                    added = True
                    break
            if added:
                break
        if added:
            continue
        for _w, did, aid in lst:
            adv = st.advs[aid]
            pk = adv.pk
            if pk in ctx.U.get(did, {}):
                continue
            rk = st.deps[did].pkeys[pk]
            best = None
            for rep, c, cc in ctx.newer(pk, rk, st.deps[did].pkeys):
                if aid in c.advset:
                    continue
                s = P.Search(ctx, did)
                r = s.bundle(pk, rep, c, cc, ctx.remaining)
                if r is None:
                    continue
                S = {q: v[3] for q, v in r[0].items()}
                key = (len(S), sorted((q, v) for q, v in S.items()))
                if best is None or key < best[0]:
                    best = (key, S)
            if best is not None:
                put(did, best[1])
                added = True
                break
        if not added:
            break
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": st.rel_text[(pk, k)]}
            for d in sorted(ctx.U) for pk, k in sorted(ctx.U[d].items())]


# ------------------------------------------------------------------ quarter
def loss_now(st, day):
    return sum(weight_on(st, d, a, day) for d in st.dep_order for a in st.exp_keys[d])


def quarter(seed, planner, days=45, slots=4, ndep=24, check=False, pfail=None):
    """One simulated quarter. Environment events come from a planner-independent random stream:
    releases, advisories, scans (some late), severity amendments, late exploit flags with `since`,
    acceptances, withdrawals; each upgrade of a plan fails with probability `pfail`."""
    f = random_fleet(seed, ndep=ndep, npkg=6, nver=3)
    st = f.st
    r = random.Random(seed * 7919 + 1)
    if pfail is None:
        pfail = (0.0, 0.1, 0.2, 0.3)[seed % 4]
    total = 0
    for day in range(1, days + 1):
        f.day = day
        if r.random() < 0.35:
            f.release(r.choice(f.pk))
        if r.random() < 0.7:
            f.advisory()
        if r.random() < 0.2:
            f.random_scan(r.choice(f.deps))
        # draws are always made so the stream does not depend on the planner
        x = [r.random() for _ in range(10)]
        live = [a for a in st.advs.values() if a.withdrawn_day is None]
        if x[0] < 0.15 and live:                                      # severity cliff
            a = live[int(x[1] * len(live)) % len(live)]
            st.apply({"k": "amend", "day": day, "advisory_id": a.advisory_id,
                      "severity": (30, 60, 80, 95)[int(x[2] * 4) % 4]})
        if x[3] < 0.10 and live:                                      # exploit found late
            cand = [a for a in live if a.exploited_day is None]
            if cand:
                a = cand[int(x[4] * len(cand)) % len(cand)]
                since = a.published_day + int(x[5] * (day - a.published_day + 1))
                st.apply({"k": "exploited", "day": day, "advisory_id": a.advisory_id, "since": min(since, day)})
        if x[6] < 0.04 and live:                                      # withdrawal
            a = live[int(x[7] * len(live)) % len(live)]
            st.apply({"k": "withdraw", "day": day, "advisory_id": a.advisory_id})
        if x[8] < 0.25:                                               # acceptance of an open exposure
            pairs = [(d, a) for d in st.dep_order for a in st.exp_keys[d]]
            if pairs:
                d, a = pairs[int(x[9] * len(pairs)) % len(pairs)]
                until = day + 3 + int(x[9] * 1e6) % 18
                st.apply({"k": "accept", "day": day, "deployment_id": d, "advisory_id": a,
                          "from": day, "until": until})
        if r.random() < 0.15:                                         # a scan arriving late
            d = r.choice(f.deps)
            late = max(0, day - r.randint(1, 5))
            chosen = r.sample(f.pk, r.randint(2, min(5, len(f.pk))))
            f.scan_at(d, {pk: r.choice(f.vers[pk]) for pk in chosen}, late)
        plan = planner(st, day, slots)
        if check:
            check_rule4(st, day, slots, plan)
        U = parse_plan(st, plan)
        for did, F in U.items():
            if random.Random(seed * 1000003 + day * 131 + int(did[1:])).random() < pfail:
                continue                                              # the team failed to carry it out
            run = dict(st.deps[did].pkeys)
            run.update(F)
            f.scan(did, {pk: st.rel_text[(pk, k)] for pk, k in run.items()})
        st.apply({"k": "plan", "day": day, "slots": slots, "upgrades": plan})
        total += loss_now(st, day)
    return total


def main():
    n = 30
    days = 45
    a = sys.argv[1:]
    if "--seeds" in a:
        n = int(a[a.index("--seeds") + 1])
    if "--days" in a:
        days = int(a[a.index("--days") + 1])
    tb = tp = 0
    worst = 0
    wins = 0
    rows = []
    for slots in (2, 4):
        for seed in range(n):
            b = quarter(seed, baseline_plan, days, slots)
            p = quarter(seed, lambda st, d, s: P.plan(st, d, s), days, slots, check=True)
            tb += b
            tp += p
            ratio = (p / b) if b else 1.0
            worst = max(worst, ratio)
            wins += p < b
            rows.append((slots, seed, b, p, ratio))
    for row in rows:
        print("slots=%d seed=%2d baseline=%9d planner=%9d ratio=%.3f" % row)
    print("TOTAL baseline=%d planner=%d ratio=%.4f worst=%.3f strictly-better=%d/%d"
          % (tb, tp, tp / tb if tb else 1, worst, wins, len(rows)))


if __name__ == "__main__":
    main()

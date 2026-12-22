"""Stage-2 quarter simulator + planner benchmark (REQ-223).

Drives the domain `State` directly (no HTTP). Four ecosystems with their real
orders, shared slots, yanks and freezes. The environment (releases, yanks,
advisories, exploit flags, freezes, self-deploys) is generated from seeded
streams independent of the planner, so every planner faces the identical quarter.
Loss = sum over days of the weights of exposures holding after that day's plan
has been carried out (spec section 11).

Run:  PYTHONPATH=src python tests/sim/sim.py [--quick]
"""
from __future__ import annotations

import os
import random
import sys
import time
from bisect import bisect_right

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from exposure import planner as P  # noqa: E402
from exposure.state import State  # noqa: E402
from exposure.versions import parse  # noqa: E402

ECOS = ("plain", "wren", "heron", "crane")


def fmt(eco, v):
    a, b, c = v
    if eco == "heron":
        return "%d.%d" % (a, b) if c == 0 else "%d.%d.%d" % (a, b, c)
    if eco == "crane":
        return "%d.%d.%d-1" % (a, b, c)
    return "%d.%d.%d" % (a, b, c)


def bump(v, rng):
    r = rng.random()
    if r < 0.6:
        return (v[0], v[1], v[2] + 1)
    if r < 0.93:
        return (v[0], v[1] + 1, 0)
    return (v[0] + 1, 0, 0)


# ---------------------------------------------------------------- baseline (updated spec 14)
def baseline_plan(st: State, day: int, slots: int):
    dow = day % 7
    items = []
    for did in st.dep_order:
        dep = st.deps[did]
        if dow not in dep.wset or st.frozen(did, day):
            continue
        for aid, e in st.exposures[did].items():
            adv = st.advs[aid]
            pk = adv.pk
            running = dep.pkeys[pk]
            cands = [k for k in st.releases.get(pk, []) if k > running and (pk, k) not in st.yanked
                     and not adv.contains(k)]
            if not cands:
                continue
            w = dep.criticality * adv.severity
            if adv.exploited_day is not None and adv.exploited_day <= day:
                w *= 10
            if day > e.fix_by:
                w *= 5
            items.append((-w, did, aid, pk, cands))
    items.sort(key=lambda t: (t[0], t[1], t[2]))
    chosen = {}        # (dep, pk) -> release key
    shared = set()     # (pk, key) of planned non-plain groups
    used = 0
    for _, did, aid, pk, cands in items:
        if (did, pk) in chosen:
            continue
        for k in cands:  # oldest first
            cost = 0 if (pk[0] != "plain" and (pk, k) in shared) else 1
            if used + cost <= slots:
                chosen[(did, pk)] = k
                used += cost
                if pk[0] != "plain":
                    shared.add((pk, k))
                break
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": st.rel_text[(pk, k)]}
            for (d, pk), k in sorted(chosen.items())]


def make_variant(cfg):
    return lambda st, day, slots: P.plan(st, day, slots, cfg)


VARIANTS = {
    "baseline(s14)": baseline_plan,
    "myopic": make_variant(P.PlannerConfig(margin=0, use_gap=False)),
    "gap (shipped)": make_variant(P.PlannerConfig()),
    "gap+7": make_variant(P.PlannerConfig(margin=7)),
    "gap+14": make_variant(P.PlannerConfig(margin=14)),
    "gap,newest": make_variant(P.PlannerConfig(prefer="newest")),
    "gap,tol10": make_variant(P.PlannerConfig(tol=10)),
}


# ---------------------------------------------------------------- scenario
def build_env(seed, npkg, days):
    rng = random.Random(seed)
    pks = [(ECOS[i % 4], "p%02d" % i) for i in range(npkg)]
    latest = {}
    tl = {d: [] for d in range(days + 1)}
    for pk in pks:
        latest[pk] = (1, 0, 0)
        tl[0].append(("release", pk, latest[pk]))
        for _ in range(rng.randint(3, 8)):
            latest[pk] = bump(latest[pk], rng)
            tl[0].append(("release", pk, latest[pk]))
    nadv = 0
    for d in range(1, days + 1):
        for pk in pks:
            if rng.random() < 0.04:
                latest[pk] = bump(latest[pk], rng)
                tl[d].append(("release", pk, latest[pk]))
            if rng.random() < 0.012:
                tl[d].append(("yank", pk, rng.random()))
        if rng.random() < 0.8:
            nadv += 1
            tl[d].append(("advisory", "A%04d" % nadv, rng.choice(pks), rng.randint(15, 100),
                          rng.choice([20, 80, 150, 300, 600, 900])))
        tl[d].append(("exploit_roll",))
    return pks, tl


def run(seed, planner, ndep=120, npkg=24, days=90, slots=6, check=True):
    pks, tl = build_env(seed, npkg, days)
    rng = random.Random(seed * 7919 + 1)
    reset = {"teams": [{"team_id": "t", "token": "t"}], "feed_token": "f", "scanner_token": "s",
             "ops_token": "o", "deployments": []}
    for i in range(ndep):
        reset["deployments"].append({"deployment_id": "d%03d" % i, "team_id": "t",
                                     "criticality": rng.randint(1, 5),
                                     "windows": rng.sample(range(7), rng.choice([1, 1, 2, 3]))})
    st = State(reset)
    loss = nups = 0
    plan_time = 0.0
    for day in range(days + 1):
        for ev in tl[day]:
            k = ev[0]
            if k == "release":
                pk, v = ev[1], ev[2]
                st.apply({"k": "release", "day": day, "ecosystem": pk[0], "package": pk[1],
                          "version": fmt(pk[0], v)})
            elif k == "yank":
                pk = ev[1]
                live = [x for x in st.releases.get(pk, []) if (pk, x) not in st.yanked]
                if len(live) > 2:
                    key = live[int(ev[2] * (len(live) - 1))]
                    st.apply({"k": "yank", "day": day, "ecosystem": pk[0], "package": pk[1],
                              "version": st.rel_text[(pk, key)]})
            elif k == "advisory":
                _, aid, pk, sev, lk = ev
                rels = st.releases.get(pk, [])
                ar = random.Random("%s%s" % (seed, aid))
                i = ar.randrange(len(rels))
                intro = None if ar.random() < 0.3 else st.rel_text[(pk, rels[i])]
                j = ar.randrange(i, len(rels))
                typ = ar.random()
                if typ < 0.82 and j + 1 < len(rels):
                    fixed = st.rel_text[(pk, rels[j + 1])]
                elif typ < 0.9:
                    fixed = None
                else:
                    fixed = None
                lo = parse(pk[0], intro) if intro else None
                hi = parse(pk[0], fixed) if fixed else None
                if lo is not None and hi is not None and not lo < hi:
                    fixed = None
                st.apply({"k": "advisory", "day": day, "advisory_id": aid, "ecosystem": pk[0],
                          "package": pk[1], "ranges": [{"introduced": intro, "fixed": fixed}],
                          "severity": sev, "likelihood": lk})
            elif k == "exploit_roll":
                for aid, a in st.advs.items():
                    if a.exploited_day is None:
                        h = random.Random("%s:%s:%s" % (seed, day, aid)).random()
                        if h < 0.008 * a.likelihood / 1000.0:
                            st.apply({"k": "exploited", "day": day, "advisory_id": aid})
        if day == 0:
            for did in st.dep_order:
                dr = random.Random("init%s%s" % (seed, did))
                plist = []
                for pk in dr.sample(pks, dr.randint(6, 14)):
                    rels = st.releases[pk]
                    idx = int(len(rels) * dr.random() ** 1.5)
                    plist.append({"ecosystem": pk[0], "package": pk[1],
                                  "version": st.rel_text[(pk, rels[min(idx, len(rels) - 1)])]})
                st.apply({"k": "scan", "day": 0, "deployment_id": did, "packages": plist})
        else:
            for did in st.dep_order:
                dr = random.Random("own%s:%s:%s" % (seed, day, did))
                x = dr.random()
                if x < 0.02:  # a team deploys on its own
                    dep = st.deps[did]
                    plist = [{"ecosystem": p[0], "package": p[1], "version": v} for p, v in sorted(dep.packages.items())]
                    if plist:
                        n = dr.randrange(len(plist))
                        pk = (plist[n]["ecosystem"], plist[n]["package"])
                        rels = st.releases[pk]
                        plist[n]["version"] = st.rel_text[(pk, rels[dr.randrange(len(rels))])]
                    st.apply({"k": "scan", "day": day, "deployment_id": did, "packages": plist})
                elif x > 0.99:  # a freeze starts tomorrow
                    lo = day + 1 + dr.randrange(3)
                    st.apply({"k": "freeze", "day": day, "deployment_id": did, "from": lo,
                              "until": lo + dr.randrange(1, 9)})
        if day >= 1:
            t1 = time.perf_counter()
            ups = planner(st, day, slots)
            plan_time += time.perf_counter() - t1
            if check:
                check_rules(st, day, slots, ups)
            st.apply({"k": "plan", "day": day, "slots": slots, "upgrades": ups})
            nups += len(ups)
            byd = {}
            for u in ups:
                byd.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for did, m in byd.items():
                dep = st.deps[did]
                plist = [{"ecosystem": p[0], "package": p[1], "version": m.get(p, v)}
                         for p, v in sorted(dep.packages.items())]
                st.apply({"k": "scan", "day": day, "deployment_id": did, "packages": plist})
        loss += day_loss(st, day)
    return loss, nups, plan_time


def day_loss(st: State, day: int) -> int:
    tot = 0
    for did, exps in st.exposures.items():
        c = st.deps[did].criticality
        for aid, e in exps.items():
            a = st.advs[aid]
            w = c * a.severity
            if a.exploited_day is not None and a.exploited_day <= day:
                w *= 10
            if day > e.fix_by:
                w *= 5
            tot += w
    return tot


def slots_used(ups):
    plain = sum(1 for u in ups if u["ecosystem"] == "plain")
    shared = {(u["ecosystem"], u["package"], u["version"]) for u in ups if u["ecosystem"] != "plain"}
    return plain + len(shared)


def check_rules(st, day, slots, ups):
    """Rule 3 (slots counted with sharing) and rule 4 (exhaustive scan)."""
    assert slots_used(ups) <= slots
    seen = set()
    for u in ups:
        did, pk = u["deployment_id"], (u["ecosystem"], u["package"])
        key = parse(pk[0], u["version"])
        dep = st.deps[did]
        assert day % 7 in dep.wset and not st.frozen(did, day)
        assert (did, pk) not in seen
        seen.add((did, pk))
        assert pk in dep.packages and key > dep.pkeys[pk]
        assert (pk, key) in st.rel_text and (pk, key) not in st.yanked
        assert st.rel_text[(pk, key)] == u["version"]
    used = slots_used(ups)
    for did in st.dep_order:
        dep = st.deps[did]
        if day % 7 not in dep.wset or st.frozen(did, day):
            continue
        for aid in st.exposures[did]:
            adv = st.advs[aid]
            pk = adv.pk
            if (did, pk) in seen:
                continue
            run_v = dep.pkeys[pk]
            rel = st.releases[pk]
            for w in rel[bisect_right(rel, run_v):]:
                if (pk, w) in st.yanked or adv.contains(w):
                    continue
                assert used >= slots, "rule 4 violated: closable pair left unplanned"


def main():
    quick = "--quick" in sys.argv
    seeds = range(3) if quick else range(30)
    slot_levels = [2, 5]
    names = list(VARIANTS)
    tot = {n: 0.0 for n in names}
    worst = {n: 0.0 for n in names}
    ptime = {n: 0.0 for n in names}
    count = 0
    for slots in slot_levels:
        for seed in seeds:
            res = {n: run(seed, VARIANTS[n], slots=slots) for n in names}
            base = res[names[0]][0]
            count += 1
            for n in names:
                tot[n] += res[n][0] / base
                worst[n] = max(worst[n], res[n][0] / base)
                ptime[n] += res[n][2]
    print("scenarios=%d (seeds x slot levels %s; loss ratio vs baseline, lower is better)" %
          (count, slot_levels))
    print("%-16s %10s %10s %10s" % ("planner", "mean", "worst", "plan_s"))
    for n in names:
        print("%-16s %10.4f %10.4f %10.2f" % (n, tot[n] / count, worst[n], ptime[n]))


if __name__ == "__main__":
    main()

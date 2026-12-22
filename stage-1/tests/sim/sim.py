"""Quarter simulator + planner benchmark (REQ-083).

Drives the domain `State` directly (no HTTP). The environment (releases,
advisories, exploit flags, self-deploys) is generated from seeded streams that
do not depend on the planner, so every planner faces the identical quarter.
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
from exposure.validation import fmt_version, parse_version  # noqa: E402


# ---------------------------------------------------------------- baseline (spec section 14)
def baseline_plan(st: State, day: int, slots: int):
    dow = day % 7
    items = []
    for did in st.dep_order:
        dep = st.deps[did]
        if dow not in dep.wset:
            continue
        for aid, e in st.exposures[did].items():
            adv = st.advs[aid]
            running = parse_version(dep.packages[adv.package])
            rel = st.releases.get(adv.package, [])
            newer = rel[bisect_right(rel, running):]
            outside = [v for v in newer if not adv.contains(v)]
            if not outside:
                continue
            w = dep.criticality * adv.severity
            if adv.exploited_day is not None and adv.exploited_day <= day:
                w *= 10
            if day > e.fix_by:
                w *= 5
            items.append((-w, did, aid, adv.package, outside[0]))
    items.sort()
    chosen = {}
    for _, did, aid, pkg, v in items:
        if len(chosen) >= slots:
            break
        if (did, pkg) not in chosen:
            chosen[(did, pkg)] = v
    return [{"deployment_id": d, "package": p, "version": fmt_version(v)}
            for (d, p), v in sorted(chosen.items())]


def make_variant(cfg):
    return lambda st, day, slots: P.plan(st, day, slots, cfg)


VARIANTS = {
    "baseline(s14)": baseline_plan,
    "myopic": make_variant(P.PlannerConfig(margin=0, use_gap=False)),
    "gap": make_variant(P.PlannerConfig(margin=0, use_gap=True)),
    "gap+7": make_variant(P.PlannerConfig(margin=7, use_gap=True)),
    "gap+21": make_variant(P.PlannerConfig(margin=21, use_gap=True)),
    "gap+7,newest": make_variant(P.PlannerConfig(margin=7, use_gap=True, prefer="newest")),
    "gap+7,xp100": make_variant(P.PlannerConfig(margin=7, use_gap=True, exploit_pct=100)),
}


# ---------------------------------------------------------------- scenario
def build_env(seed: int, ndep: int, npkg: int, days: int):
    """Planner-independent timeline of environment events."""
    rng = random.Random(seed)
    pkgs = ["p%02d" % i for i in range(npkg)]
    latest = {}
    timeline = {d: [] for d in range(days + 1)}
    for p in pkgs:
        latest[p] = (1, 0, 0)
        timeline[0].append(("release", p, (1, 0, 0)))
        for _ in range(rng.randint(3, 8)):
            latest[p] = bump(latest[p], rng)
            timeline[0].append(("release", p, latest[p]))
    nadv = 0
    pending = []
    for d in range(1, days + 1):
        for p in pkgs:
            if rng.random() < 0.04:
                latest[p] = bump(latest[p], rng)
                timeline[d].append(("release", p, latest[p]))
        for (rd, p, v) in [x for x in pending if x[0] == d]:
            timeline[d].append(("release", p, v))
        if rng.random() < 0.8:
            p = rng.choice(pkgs)
            rels = sorted(v for (k, pp, v) in sum(timeline.values(), []) if k == "release" and pp == p) \
                if False else None
            nadv += 1
            timeline[d].append(("advisory", "A%04d" % nadv, p, rng.random(), rng.randint(15, 100),
                                rng.choice([20, 80, 150, 300, 600, 900]), rng.random()))
        timeline[d].append(("exploit_roll", rng.random()))
    return pkgs, timeline


def bump(v, rng):
    r = rng.random()
    if r < 0.6:
        return (v[0], v[1], v[2] + 1)
    if r < 0.93:
        return (v[0], v[1] + 1, 0)
    return (v[0] + 1, 0, 0)


def run(seed, planner, ndep=80, npkg=20, days=120, slots=6):
    pkgs, tl = build_env(seed, ndep, npkg, days)
    rng = random.Random(seed * 7919 + 1)
    reset = {"teams": [{"team_id": "t", "token": "t"}], "feed_token": "f", "scanner_token": "s",
             "ops_token": "o", "deployments": []}
    for i in range(ndep):
        wins = rng.sample(range(7), rng.choice([1, 1, 2, 3]))
        reset["deployments"].append({"deployment_id": "d%03d" % i, "team_id": "t",
                                     "criticality": rng.randint(1, 5), "windows": wins})
    st = State(reset)
    exploit_rng = random.Random(seed * 31 + 7)
    loss = 0
    nups = 0
    t0 = time.perf_counter()
    plan_time = 0.0
    for day in range(days + 1):
        for ev in tl[day]:
            k = ev[0]
            if k == "release":
                st.apply({"k": "release", "day": day, "package": ev[1], "version": fmt_version(ev[2])})
            elif k == "advisory":
                _, aid, p, r1, sev, lk, r2 = ev
                rels = st.releases.get(p, [])
                if not rels:
                    continue
                ar = random.Random("%s%s" % (seed, aid))
                i = ar.randrange(len(rels))
                intro = None if ar.random() < 0.3 else fmt_version(rels[i])
                j = ar.randrange(i, len(rels))
                typ = ar.random()
                if typ < 0.82 and j + 1 < len(rels):
                    fixed = fmt_version(rels[j + 1]) if intro is None or rels[j + 1] > rels[i] else None
                elif typ < 0.9:
                    fixed = None
                else:
                    fixed = fmt_version((rels[-1][0], rels[-1][1], rels[-1][2] + 1))
                ranges = [{"introduced": intro, "fixed": fixed}]
                if intro is not None and fixed is not None and parse_version(intro) >= parse_version(fixed):
                    ranges = [{"introduced": intro, "fixed": None}]
                st.apply({"k": "advisory", "day": day, "advisory_id": aid, "package": p,
                          "ranges": ranges, "severity": sev, "likelihood": lk})
            elif k == "exploit_roll":
                for aid, a in st.advs.items():
                    if a.exploited_day is None:
                        h = random.Random("%s:%s:%s" % (seed, day, aid)).random()
                        if h < 0.008 * a.likelihood / 1000.0:
                            st.apply({"k": "exploited", "day": day, "advisory_id": aid})
        # day 0: initial scans
        if day == 0:
            for did in st.dep_order:
                dr = random.Random("init%s%s" % (seed, did))
                chosen = dr.sample(pkgs, dr.randint(6, 14))
                plist = []
                for p in chosen:
                    rels = st.releases[p]
                    idx = int(len(rels) * dr.random() ** 1.5)
                    plist.append({"package": p, "version": fmt_version(rels[min(idx, len(rels) - 1)])})
                st.apply({"k": "scan", "day": 0, "deployment_id": did, "packages": plist})
        # teams deploy on their own (random, planner independent draws)
        elif True:
            for did in st.dep_order:
                dr = random.Random("own%s:%s:%s" % (seed, day, did))
                if dr.random() < 0.02:
                    dep = st.deps[did]
                    plist = [{"package": p, "version": v} for p, v in dep.packages.items()]
                    if plist:
                        x = dr.randrange(len(plist))
                        rels = st.releases[plist[x]["package"]]
                        plist[x]["version"] = fmt_version(rels[dr.randrange(len(rels))])
                    st.apply({"k": "scan", "day": day, "deployment_id": did, "packages": plist})
        if day >= 1:
            t1 = time.perf_counter()
            ups = planner(st, day, slots)
            plan_time += time.perf_counter() - t1
            check_rules(st, day, slots, ups)
            st.apply({"k": "plan", "day": day, "slots": slots, "upgrades": ups})
            nups += len(ups)
            byd = {}
            for u in ups:
                byd.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
            for did, m in byd.items():
                dep = st.deps[did]
                plist = [{"package": p, "version": m.get(p, v)} for p, v in dep.packages.items()]
                st.apply({"k": "scan", "day": day, "deployment_id": did, "packages": plist})
        loss += st.summary_at(day) if hasattr(st, "summary_at") else day_loss(st, day)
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


def check_rules(st, day, slots, ups):
    """Rule 3 always; rule 4 (fill unless nothing closes) checked here."""
    assert len(ups) <= slots
    seen = set()
    for u in ups:
        did, pkg, v = u["deployment_id"], u["package"], parse_version(u["version"])
        dep = st.deps[did]
        assert day % 7 in dep.wset
        assert (did, pkg) not in seen
        seen.add((did, pkg))
        assert pkg in dep.packages and v > parse_version(dep.packages[pkg])
        assert v in st.releases[pkg]
    if len(ups) < slots:
        for did in st.dep_order:
            dep = st.deps[did]
            if day % 7 not in dep.wset:
                continue
            for aid in st.exposures[did]:
                adv = st.advs[aid]
                if (did, adv.package) in seen:
                    continue
                run_v = parse_version(dep.packages[adv.package])
                for w in st.releases[adv.package][bisect_right(st.releases[adv.package], run_v):]:
                    assert adv.contains(w), "rule 4 violated: closable pair left unplanned"


def main():
    quick = "--quick" in sys.argv
    seeds = range(3) if quick else range(10)
    slot_levels = [3, 8, 30]
    names = list(VARIANTS)
    tot = {n: 0 for n in names}
    worst = {n: 0.0 for n in names}
    ptime = {n: 0.0 for n in names}
    rows = []
    for slots in slot_levels:
        for seed in seeds:
            res = {n: run(seed, VARIANTS[n], slots=slots) for n in names}
            base = res[names[0]][0]
            rows.append((slots, seed, base))
            for n in names:
                tot[n] += res[n][0] / base
                worst[n] = max(worst[n], res[n][0] / base)
                ptime[n] += res[n][2]
    count = len(slot_levels) * len(seeds)
    print("scenarios=%d  (loss ratio vs baseline; lower is better)" % count)
    print("%-16s %10s %10s %10s" % ("planner", "mean", "worst", "plan_s"))
    for n in names:
        print("%-16s %10.4f %10.4f %10.2f" % (n, tot[n] / count, worst[n], ptime[n]))


if __name__ == "__main__":
    main()

"""Stage-4 max-volume timing: full history (180 days, a scan per deployment per day, late scans,
amendments, acceptances), restart replay, first-touch as_of / known reads, late-scan recompute.

    PYTHONPATH=src python tests/perf4.py
"""
import random
import resource
import sys
import time

sys.path.insert(0, "src")
from exposure import service as svcmod             # noqa: E402
from exposure.state import State                   # noqa: E402


def build_events(seed=3, ndep=300, npkg=100, nver=30, nadv=600, days=180, run=30):
    r = random.Random(seed)
    reset = {"teams": [{"team_id": "t", "token": "t"}],
             "deployments": [{"deployment_id": "d%03d" % i, "team_id": "t", "criticality": r.randint(1, 5),
                              "windows": list(range(7))} for i in range(ndep)],
             "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
    pk = ["p%02d" % i for i in range(npkg)]
    eco = lambda i: ("plain", "wren", "heron", "crane")[i % 4]
    ev = []
    for i, p in enumerate(pk):
        for j in range(nver):
            ev.append({"k": "release", "day": 0, "ecosystem": eco(i), "package": p,
                       "version": "1.%d.0" % j, "requires": []})
    adv_day = sorted(r.randint(0, days - 20) for _ in range(nadv))
    state = {}
    for d in range(days):
        while adv_day and adv_day[0] == d:
            adv_day.pop(0)
            a = len([e for e in ev if e["k"] == "advisory"])
            i = r.randrange(npkg)
            lo = r.randint(0, nver - 2)
            ev.append({"k": "advisory", "day": d, "advisory_id": "A%04d" % a, "ecosystem": eco(i),
                       "package": pk[i], "severity": r.choice([30, 60, 80, 95]), "likelihood": 100,
                       "ranges": [{"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % r.randint(lo + 1, nver)}]})
        if d % 9 == 4:
            for k in range(6):
                a = "A%04d" % r.randrange(max(1, len([e for e in ev if e["k"] == "advisory"])))
                if k % 2 == 0:
                    ev.append({"k": "amend", "day": d, "advisory_id": a, "severity": r.choice([30, 60, 95])})
        for di in range(ndep):
            did = "d%03d" % di
            cur = state.get(did)
            if cur is None:
                cur = state[did] = {i: r.randint(0, nver // 2) for i in r.sample(range(npkg), run)}
            elif r.random() < 0.08:
                i = r.choice(list(cur))
                cur[i] = min(nver - 1, cur[i] + 1)
            ev.append({"k": "scan", "day": d, "deployment_id": did,
                       "packages": [{"ecosystem": eco(i), "package": pk[i], "version": "1.%d.0" % v}
                                    for i, v in sorted(cur.items(), key=lambda t: (eco(t[0]), pk[t[0]]))]})
    return reset, ev, state, pk, eco


def main():
    reset, ev, cur, pk, eco = build_events()
    t = time.perf_counter()
    st = State(reset)
    for e in ev:
        st.apply(e)
    print("replay %d events: %.2fs   rss=%dMB" % (len(ev), time.perf_counter() - t,
                                                  resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024))
    import gc
    gc.collect()
    gc.freeze()
    n_open = sum(len(v) for v in st.exposures.values())
    n_iv = sum(len(v) for v in st.ivals.values())
    print("open=%d intervals=%d highest=%d" % (n_open, n_iv, st.highest))
    r = random.Random(5)
    # late scans (within 14 days), recompute path
    times = []
    for k in range(40):
        did = "d%03d" % r.randrange(300)
        day = st.highest - r.randint(1, 14)
        packs = [{"ecosystem": eco(i), "package": pk[i], "version": "1.%d.0" % r.randint(0, 12)}
                 for i in sorted(r.sample(range(100), 30), key=lambda i: (eco(i), pk[i]))]
        t = time.perf_counter()
        st.apply({"k": "scan", "day": day, "deployment_id": did, "packages": packs})
        times.append(time.perf_counter() - t)
    print("late scan apply: max %.3fs mean %.3fs" % (max(times), sum(times) / len(times)))
    st.apply({"k": "accept", "day": st.highest, "deployment_id": "d000", "advisory_id": "A0001",
              "from": st.highest, "until": st.highest + 3}) if "A0001" in st.exposures["d000"] else None
    # first-touch reads
    svc = svcmod.Service.__new__(svcmod.Service)
    svc.state = st
    worst = 0
    for known in (st.highest, st.highest - 3, st.highest - 20, 100, 30):
        for d in (known, max(0, known - 5), known // 2):
            for path, fn in (("summary", lambda q: svc.get_summary(q)),
                             ("exposures", lambda q: svc.get_exposures("ops", q))):
                q = {"as_of": str(d), "known": str(known), "limit": "500"}
                t = time.perf_counter()
                fn(q)
                dt = time.perf_counter() - t
                worst = max(worst, dt)
                t = time.perf_counter()
                fn(q)
        q = {"as_of": str(known), "limit": "500"}
        t = time.perf_counter()
        svc.get_exposures("ops", q)
        svc.get_summary(q)
        worst = max(worst, time.perf_counter() - t)
    print("worst first-touch read: %.3fs" % worst)
    from exposure import planner
    t = time.perf_counter()
    p = planner.plan(st, st.highest + 1, 60)
    print("plan(60 slots): %.3fs upgrades=%d" % (time.perf_counter() - t, len(p)))


if __name__ == "__main__":
    main()

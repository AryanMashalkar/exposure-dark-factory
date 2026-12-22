"""Max-volume planner/summary timing. Run: PYTHONPATH=src python tests/perf.py"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from exposure import planner  # noqa: E402
from exposure.state import State  # noqa: E402


def build(seed=1, skew=False):
    rng = random.Random(seed)
    teams = [{"team_id": "t%d" % i, "token": "tok%d" % i} for i in range(20)]
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rng.randint(1, 5),
             "windows": list(range(7))} for i in range(300)]
    st = State({"teams": teams, "deployments": deps, "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    pk = ["p%d" % i for i in range(100)]
    eco = lambda p: ("plain", "wren", "heron", "crane")[int(p[1:]) % 4]
    eco = {p: ("plain", "wren", "heron", "crane")[i % 4] for i, p in enumerate(pk)}
    nrel = {p: 30 for p in pk}
    if skew:
        nrel = {p: 1 for p in pk}
        nrel["p0"] = 2901
    for p in pk:
        for k in range(nrel[p]):
            st.apply({"k": "release", "day": 0, "ecosystem": eco[p], "package": p, "version": "1.%d.%d" % (k // 50, k % 50)})
    for i in range(600):
        p = "p0" if skew and i % 2 == 0 else rng.choice(pk)
        n = nrel[p]
        a = rng.randrange(n)
        b = rng.randrange(a, n)
        lo = "1.%d.%d" % (a // 50, a % 50)
        hi = "1.%d.%d" % ((b + 1) // 50, (b + 1) % 50)
        st.apply({"k": "advisory", "day": 1, "advisory_id": "A%03d" % i, "ecosystem": eco[p], "package": p,
                  "ranges": [{"introduced": lo, "fixed": hi}], "severity": rng.randint(10, 100),
                  "likelihood": 100})
    for d in deps:
        chosen = ["p0"] + rng.sample(pk[1:], 29) if skew else rng.sample(pk, 30)
        pl = []
        for p in chosen:
            k = rng.randrange(nrel[p])
            pl.append({"ecosystem": eco[p], "package": p, "version": "1.%d.%d" % (k // 50, k % 50)})
        st.apply({"k": "scan", "day": 2, "deployment_id": d["deployment_id"], "packages": pl})
    return st


SLOTS = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
for skew in (False, True):
    st = build(skew=skew)
    nexp = sum(len(v) for v in st.exposures.values())
    t = time.perf_counter()
    ups = planner.plan(st, 7, SLOTS)
    t1 = time.perf_counter() - t
    t = time.perf_counter()
    st.summary()
    t2 = time.perf_counter() - t
    print("skew=%s exposures=%d plan(%d slots): %.0f ms, %d upgrades; summary %.0f ms" %
          (skew, nexp, SLOTS, t1 * 1000, len(ups), t2 * 1000))

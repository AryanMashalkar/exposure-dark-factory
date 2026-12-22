"""Max-volume timing: planner on dependency graphs (random, chains, cycles, many versions) and as_of reads.

    PYTHONPATH=src python tests/perf.py
"""
import random
import sys
import time

sys.path.insert(0, "src")
from exposure import planner                       # noqa: E402
from exposure.state import State                   # noqa: E402


def build(kind, seed=1, ndep=300, npkg=100, nver=30, nadv=600, run=30):
    r = random.Random(seed)
    reset = {"teams": [{"team_id": "t", "token": "t"}],
             "deployments": [{"deployment_id": "d%03d" % i, "team_id": "t", "criticality": r.randint(1, 5),
                              "windows": list(range(7))} for i in range(ndep)],
             "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
    st = State(reset)
    pk = ["p%02d" % i for i in range(npkg)]
    eco = lambda i: ("plain", "wren", "heron", "crane")[i % 4]
    for i, p in enumerate(pk):
        for j in range(nver):
            reqs = []
            same = [q for k, q in enumerate(pk) if k != i and k % 4 == i % 4]
            if kind == "chain":
                nxt = pk[(i + 4) % npkg]
                reqs = [{"package": nxt, "range": {"introduced": None, "fixed": "1.%d.0" % (j + 3)}}]
            elif kind == "cycle":
                nxt = pk[(i + 4) % npkg]
                reqs = [{"package": nxt, "range": {"introduced": "1.%d.0" % max(0, j - 3), "fixed": None}}]
            elif kind == "random":
                for q in r.sample(same, 3):
                    lo = r.choice([None, "1.%d.0" % r.randint(0, nver - 1)])
                    hi = r.choice([None, "1.%d.0" % r.randint(1, nver)])
                    if lo and hi and int(lo.split(".")[1]) >= int(hi.split(".")[1]):
                        hi = None
                    reqs.append({"package": q, "range": {"introduced": lo, "fixed": hi}})
            st.apply({"k": "release", "day": 0, "ecosystem": eco(i), "package": p,
                      "version": "1.%d.0" % j, "requires": reqs})
    for a in range(nadv):
        i = r.randrange(npkg)
        lo = r.randint(0, nver - 2)
        st.apply({"k": "advisory", "day": 1, "advisory_id": "A%04d" % a, "ecosystem": eco(i), "package": pk[i],
                  "severity": r.choice([30, 60, 80, 95]), "likelihood": 100,
                  "ranges": [{"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % r.randint(lo + 1, nver)}]})
    for d in range(ndep):
        chosen = r.sample(range(npkg), run)
        st.apply({"k": "scan", "day": 2 + d % 3, "deployment_id": "d%03d" % d,
                  "packages": [{"ecosystem": eco(i), "package": pk[i], "version": "1.%d.0" % r.randint(0, nver // 2)}
                               for i in chosen]})
    return st


def main():
    worst = 0
    for kind in ("none", "random", "chain", "cycle"):
        st = build(kind)
        n = sum(len(v) for v in st.exposures.values())
        for slots in (10, 60, 1000):
            t = time.perf_counter()
            p = planner.plan(st, 10, slots)
            dt = time.perf_counter() - t
            worst = max(worst, dt)
            print("%-7s open=%5d slots=%4d upgrades=%4d plan=%.3fs" % (kind, n, slots, len(p), dt))
        for d in (2, 3, 4):
            t = time.perf_counter()
            st.summary_asof(d)
            dt = time.perf_counter() - t
            worst = max(worst, dt)
        print("%-7s as_of summary %.3fs" % (kind, dt))
    print("worst %.3fs" % worst)


if __name__ == "__main__":
    main()

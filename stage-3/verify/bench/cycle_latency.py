"""HTTP plan latency at max volume: all packages in 4-cycles of requirements (adversarial) vs no requirements (typical).
Usage: TARGET=host:port python3 cycle_latency.py"""
import sys, os, random, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vlib import *

ND, NP, NV, NA = 300, 100, 30, 600


def world(cyc, seed):
    r = random.Random(seed)
    reset([{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(ND)])
    names = ["p%03d" % i for i in range(NP)]
    for i, p in enumerate(names):
        g = i // 4 * 4
        nxt = names[g + (i - g + 1) % 4] if g + 3 < NP else names[(i + 1) % NP]
        for v in range(NV):
            rq = [req(nxt, "1.%d.0" % max(0, v - 3), None)] if cyc else None
            s, _ = release(p, "1.%d.0" % v, 0, "wren", rq)
            assert s == 201
    for a in range(NA):
        p = r.choice(names)
        lo = r.randint(0, NV - 8)
        assert advisory("A%04d" % a, p, [rng("1.%d.0" % lo, "1.%d.0" % (lo + r.randint(2, 7)))], r.choice([50, 80, 95]), 5, 0, "wren")[0] == 201
    for i in range(ND):
        ps = r.sample(names, 30)
        s, j = scan("D%03d" % i, [("wren", p, "1.%d.0" % r.randint(0, NV - 9)) for p in ps], 0)
        assert s == 200, j


def measure(label, cyc):
    world(cyc, 11)
    s, j = get("/summary", OPS)
    out = []
    for day, slots in ((1, 60), (2, 1000), (3, 60), (4, 1000)):
        t = time.time()
        s, j = post("/plans", {"day": day, "slots": slots}, OPS)
        dt = (time.time() - t) * 1000
        assert s == 201, (s, j)
        out.append((slots, dt, len(j["plan"]["upgrades"])))
    print(label, "open_exposures=%s" % (summary()["open_exposures"],), " ".join("slots=%d:%.0fms(%d ups)" % o for o in out), flush=True)
    return max(o[1] for o in out)


if __name__ == "__main__":
    wait_health()
    a = measure("typical(no requires)", False)
    b = measure("all-4-cycle", True)
    print("MAX plan request: typical %.0f ms, 4-cycle %.0f ms (limit 900 ms)" % (a, b))

"""Max-volume restart + memory check inside a container limited to 2 CPUs / 3 GiB.
Usage: TARGET=127.0.0.1:<port> CONTAINER=<name> python3 restart_memory.py
Loads 300 deployments x 30 packages, 3000 releases, 600 advisories, a scan per deployment for DAYS days (plus late scans,
amendments and acceptances), kills the container with SIGKILL, measures time to healthy and memory, then reads first-touch."""
import sys, os, random, time, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vlib import *

ND, NP, NV, NA = 300, 100, 30, 600
DAYS = int(os.environ.get("DAYS", "180"))


def mem():
    r = sh("docker stats --no-stream --format '{{.MemUsage}}' %s" % CONTAINER)
    return r.stdout.strip()


def main():
    rnd = random.Random(77)
    wait_health(60)
    reset([{"deployment_id": "D%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(ND)])
    names = ["p%03d" % i for i in range(NP)]
    t0 = time.time()
    for p in names:
        for v in range(NV):
            assert release(p, "1.%d.0" % v, 0)[0] == 201
    for a in range(NA):
        p = rnd.choice(names)
        lo = rnd.randint(0, NV - 8)
        assert advisory("A%04d" % a, p, [rng("1.%d.0" % lo, "1.%d.0" % (lo + rnd.randint(2, 7)))], rnd.choice([30, 60, 80, 95]), 5, 0)[0] == 201
    runs = {}
    n = 0
    lat = []
    for day in range(1, DAYS + 1):
        for i in range(ND):
            dep = "D%03d" % i
            if dep not in runs:
                runs[dep] = {p: "1.%d.0" % rnd.randint(0, NV - 9) for p in rnd.sample(names, 30)}
            else:
                for p in rnd.sample(list(runs[dep]), 2):
                    runs[dep][p] = "1.%d.0" % rnd.randint(0, NV - 9)
            dday = day if rnd.random() > 0.05 or day < 15 else day - rnd.randint(1, 14)
            s, j = scan(dep, [(p, v) for p, v in runs[dep].items()], dday)
            assert s == 200, (s, j)
            lat.append(call.last_dt)
            n += 1
        if day % 10 == 0:
            for a in rnd.sample(range(NA), 3):
                assert post("/advisories/A%04d/amendments" % a, {"day": day, "severity": rnd.choice([20, 50, 80])}, FEED)[0] == 200
        if day % 9 == 0:
            s, j = post("/plans", {"day": day, "slots": 60}, OPS)
            assert s == 201
            lat.append(call.last_dt)
        if day % 30 == 0:
            print("  day %d scans=%d elapsed=%.0fs" % (day, n, time.time() - t0), flush=True)
    s = summary()
    print("loaded %d scans in %.0fs; open=%d; write p50=%.1fms p99=%.1fms max=%.1fms; mem=%s" % (n, time.time() - t0, s["open_exposures"], sorted(lat)[len(lat) // 2] * 1000,
          sorted(lat)[int(len(lat) * .99)] * 1000, max(lat) * 1000, mem()))
    snap = (get("/exposures?limit=500", OPS)[1], summary(), get("/exposures?limit=500&as_of=%d&known=%d" % (DAYS // 2, DAYS - 3), OPS)[1])
    r = sh("docker kill -s KILL %s" % CONTAINER)
    t1 = time.time()
    sh("docker start %s" % CONTAINER)
    ok = wait_health(120)
    dt = time.time() - t1
    print("restart (SIGKILL) to healthy: %.1fs ok=%s mem=%s" % (dt, ok, mem()), flush=True)
    assert ok and dt < 60, "restart too slow"
    assert (get("/exposures?limit=500", OPS)[1], summary(), get("/exposures?limit=500&as_of=%d&known=%d" % (DAYS // 2, DAYS - 3), OPS)[1]) == snap, "state changed across restart"
    rl = []
    for _ in range(80):
        a = rnd.randint(0, DAYS)
        k = rnd.randint(a, DAYS)
        s, j = get("/exposures?limit=500&as_of=%d&known=%d" % (a, k), OPS)
        assert s == 200
        rl.append(call.last_dt)
        s, j = get("/summary?as_of=%d&known=%d" % (a, k), OPS)
        assert s == 200
        rl.append(call.last_dt)
    rl.sort()
    print("first-touch reads after restart n=%d p50=%.1fms p99=%.1fms max=%.1fms; mem=%s" % (len(rl), rl[len(rl) // 2] * 1000, rl[int(len(rl) * .99)] * 1000, rl[-1] * 1000, mem()))
    print("RESULT ok")


if __name__ == "__main__":
    main()

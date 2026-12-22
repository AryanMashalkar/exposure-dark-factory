"""HTTP load check at 50 in flight. Usage: python tests/load_check.py http://127.0.0.1:8080
Asserts: exactly one winner among duplicate releases/plans, and reports p99 latency."""
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

U = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"


def call(method, path, tok=None, body=None, key=None):
    h = {"Content-Type": "application/json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    if key:
        h["Idempotency-Key"] = key
    req = urllib.request.Request(U + path, method=method, headers=h,
                                 data=None if body is None else json.dumps(body).encode())
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            code, out = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, out = e.code, e.read()
    return code, out, time.perf_counter() - t


call("POST", "/_test/reset", body={
    "teams": [{"team_id": "t1", "token": "tt1"}],
    "deployments": [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 3, "windows": list(range(7))}
                    for i in range(50)],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
lat = []


def job(i):
    kind = i % 5
    if kind == 0:
        r = call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}, "rel%d" % i)
    elif kind == 1:
        r = call("POST", "/plans", "ops", {"day": 1, "slots": 5}, "plan%d" % i)
    elif kind == 2:
        r = call("GET", "/summary", "ops")
    elif kind == 3:
        r = call("GET", "/exposures", "ops")
    else:
        r = call("POST", "/releases", "feed", {"package": "p%d" % i, "version": "1.0.0", "day": 0}, "r%d" % i)
    lat.append(r[2])
    return kind, r[0]


with ThreadPoolExecutor(50) as ex:
    res = list(ex.map(job, range(500)))
dup_rel = sorted(c for k, c in res if k == 0)
plans = sorted(c for k, c in res if k == 1)
assert dup_rel.count(201) == 1 and dup_rel.count(409) == len(dup_rel) - 1, dup_rel
assert plans.count(201) == 1 and plans.count(409) == len(plans) - 1, plans
assert all(c < 500 for _, c in res)
lat.sort()
print("OK 500 requests @50 in flight: p50 %.0f ms, p99 %.0f ms, max %.0f ms" %
      (lat[len(lat) // 2] * 1000, lat[int(len(lat) * .99)] * 1000, lat[-1] * 1000))

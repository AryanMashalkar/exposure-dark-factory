"""Independent black-box helpers (stdlib only). Talks HTTP only."""
import http.client, json, os, re, itertools, time, subprocess

BASE = os.environ.get("TARGET", "127.0.0.1:8080")
HOST, PORT = BASE.split(":")[0], int(BASE.split(":")[1])
CONTAINER = os.environ.get("CONTAINER", "")
FEED, SCAN, OPS = "feed-tok-0", "scan-tok-0", "ops-tok-0"
T1, T2 = "team-tok-1", "team-tok-2"
ALL_LAT = []
_ctr = itertools.count(1)
_run = str(os.getpid())


def key():
    return "k-%s-%d" % (_run, next(_ctr))


def call(method, path, body=None, token=None, idem=None, raw=None, headers=None, timeout=12):
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    if idem is not None:
        h["Idempotency-Key"] = idem
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    t0 = time.perf_counter()
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    txt = r.read()
    dt = time.perf_counter() - t0
    c.close()
    try:
        js = json.loads(txt) if txt else None
    except Exception:
        js = {"_raw": txt.decode("utf8", "replace")}
    call.last_dt = dt
    ALL_LAT.append(dt)
    return r.status, js


def post(path, body, token, idem="auto", **kw):
    if idem == "auto":
        idem = key()
    return call("POST", path, body, token, idem, **kw)


def get(path, token):
    return call("GET", path, None, token)


DEPS = [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
    {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]},
    {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
]


def reset(deps=None, teams=None):
    body = {"teams": teams or [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
            "deployments": DEPS if deps is None else deps,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    s, _ = call("POST", "/_test/reset", body, timeout=15)
    assert s == 204, "reset failed %s" % s


def release(pkg, ver, day=0):
    return post("/releases", {"package": pkg, "version": ver, "day": day}, FEED)


def advisory(aid, pkg, ranges, sev=50, lik=10, day=0):
    return post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                "severity": sev, "likelihood": lik, "day": day}, FEED)


def scan(dep, pkgs, day):
    return post("/deployments/%s/scans" % dep, {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, SCAN)


def exposures(token=OPS, q=""):
    s, j = get("/exposures" + q, token)
    return s, j


def summary():
    s, j = get("/summary", OPS)
    assert s == 200, (s, j)
    return j


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


def vt(v):
    return tuple(int(x) for x in v.split("."))


def wait_health(timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s, _ = call("GET", "/health", timeout=2)
            if s == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

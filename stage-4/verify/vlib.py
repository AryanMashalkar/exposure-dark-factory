"""Independent black-box helpers for stage 2 (stdlib only). HTTP only."""
import http.client, json, os, itertools, time, subprocess

BASE = os.environ.get("TARGET", "127.0.0.1:8080")
HOST, PORT = BASE.split(":")[0], int(BASE.split(":")[1])
CONTAINER = os.environ.get("CONTAINER", "")
NORM = os.environ.get("NORM", "") == "1"    # regression mode: strip ecosystem=="plain" from responses (stage-1 shapes)
NORM4 = os.environ.get("NORM4", "") == "1"  # regression mode: strip stage-4 additions (amended_day, withdrawn_day, accepted_until)
NORM3 = os.environ.get("NORM3", "") == "1"  # regression mode: strip stage-3 additions (via, requires==[]) (stage-1/2 shapes)
FEED, SCAN, OPS = "feed-tok-0", "scan-tok-0", "ops-tok-0"
T1, T2 = "team-tok-1", "team-tok-2"
ALL_LAT = []
_ctr = itertools.count(1)
_run = str(os.getpid())


def key():
    return "k-%s-%d" % (_run, next(_ctr))


def _strip(x, plain=True, s3=True):
    if isinstance(x, dict):
        return {k: _strip(v, plain, s3) for k, v in x.items()
                if not (plain and k == "ecosystem" and v == "plain") and not (s3 and (k == "via" or (k == "requires" and v == []))) and not (NORM4 and k in ("amended_day", "withdrawn_day", "accepted_until")) }
    if isinstance(x, list):
        return [_strip(v, plain, s3) for v in x]
    return x


def call(method, path, body=None, token=None, idem=None, raw=None, headers=None, timeout=12, target=None, norm=None):
    host, port = (HOST, PORT) if target is None else (target.split(":")[0], int(target.split(":")[1]))
    c = http.client.HTTPConnection(host, port, timeout=timeout)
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
    call.last_headers = dict(r.getheaders())
    c.close()
    try:
        js = json.loads(txt) if txt else None
    except Exception:
        js = {"_raw": txt.decode("utf8", "replace")}
    call.last_dt = dt
    call.last_raw = txt
    ALL_LAT.append(dt)
    if not path.startswith("/_test/export"):
        if norm is True:
            js = _strip(js, True, True)
        elif norm is None and (NORM or NORM3 or NORM4):
            js = _strip(js, NORM, NORM3)
    return r.status, js


def post(path, body, token, idem="auto", **kw):
    if idem == "auto":
        idem = key()
    return call("POST", path, body, token, idem, **kw)


def get(path, token, **kw):
    return call("GET", path, None, token, **kw)


DEPS = [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
    {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]},
    {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
]


def reset(deps=None, teams=None, target=None):
    body = {"teams": teams or [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
            "deployments": DEPS if deps is None else deps,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    s, _ = call("POST", "/_test/reset", body, timeout=15, target=target)
    assert s == 204, "reset failed %s" % s


def release(pkg, ver, day=0, eco=None, requires=None):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return post("/releases", b, FEED)


def req(pkg, intro=None, fixed=None):
    return {"package": pkg, "range": {"introduced": intro, "fixed": fixed}}


def advisory(aid, pkg, ranges, sev=50, lik=10, day=0, eco=None):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/advisories", b, FEED)


def scan(dep, pkgs, day):
    """pkgs: (pkg, ver) or (eco, pkg, ver)"""
    ents = []
    for t in pkgs:
        if len(t) == 3:
            ents.append({"ecosystem": t[0], "package": t[1], "version": t[2]})
        else:
            ents.append({"package": t[0], "version": t[1]})
    return post("/deployments/%s/scans" % dep, {"day": day, "packages": ents}, SCAN)


def yank(pkg, ver, day, eco=None, token=FEED):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/yanks", b, token)


def freeze(dep, frm, until, day, token=OPS):
    return post("/freezes", {"deployment_id": dep, "from": frm, "until": until, "day": day}, token)


def exposures(token=OPS, q=""):
    return get("/exposures" + q, token)


def summary():
    s, j = get("/summary", OPS)
    assert s == 200, (s, j)
    return j


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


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


def vt(v):
    return tuple(int(x) for x in v.split("."))

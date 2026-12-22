"""Stage 4: timeline / worlds oracle plus targeted behaviours."""
import random

import pytest

from conftest import RESET

INF = 1 << 60
PKGS = ["p1", "p2", "p3"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"]


def vt(s):
    return tuple(int(x) for x in s.split("."))


def sla(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


def in_ranges(v, ranges):
    for r in ranges:
        lo, hi = r["introduced"], r["fixed"]
        if (lo is None or v >= vt(lo)) and (hi is None or v < vt(hi)):
            return True
    return False


class Oracle:
    """Naive re-derivation of a world from the accepted requests (independent of the service)."""

    def __init__(self, deps):
        self.deps = deps
        self.acc = []          # accepted requests in acceptance order

    def add(self, **r):
        r["seq"] = len(self.acc) + 1
        self.acc.append(r)

    def cut(self, known):
        if known is None:
            return INF
        for r in self.acc:
            if r["day"] > known:
                return r["seq"]
        return INF

    def world(self, d, c):
        reqs = [r for r in self.acc if r["seq"] < c]
        tl = sorted([r for r in reqs if r["day"] <= d and r["kind"] in
                     ("scan", "advisory", "amend", "withdraw")], key=lambda r: (r["day"], r["seq"]))
        run = {did: {} for did in self.deps}
        adv = {}
        open_ = {}
        for r in tl:
            k = r["kind"]
            if k == "scan":
                run[r["dep"]] = {p: v for p, v in r["pkgs"]}
            elif k == "advisory":
                adv[r["aid"]] = {"pkg": r["pkg"], "ranges": r["ranges"]}
            elif k == "amend":
                if "ranges" in r:
                    adv[r["aid"]]["ranges"] = r["ranges"]
            elif k == "withdraw":
                adv[r["aid"]]["ranges"] = []
            for did in self.deps:
                for aid, a in adv.items():
                    v = run[did].get(a["pkg"])
                    holds = v is not None and in_ranges(vt(v), a["ranges"])
                    key = (did, aid)
                    if holds and key not in open_:
                        open_[key] = r["day"]
                    elif not holds and key in open_:
                        del open_[key]
        sev = {}
        expl = {}
        for r in reqs:
            if r["kind"] == "advisory":
                sev.setdefault(r["aid"], r["severity"])
                if r["day"] <= d:
                    sev[r["aid"]] = r["severity"]
        for r in sorted(reqs, key=lambda r: (r["day"], r["seq"])):
            if r["kind"] == "amend" and r["day"] <= d and "severity" in r:
                sev[r["aid"]] = r["severity"]
            if r["kind"] == "exploited":
                expl[r["aid"]] = r["since"]
        crit = {}
        for did, c0 in self.deps.items():
            cv = c0
            for r in sorted(reqs, key=lambda r: (r["day"], r["seq"])):
                if r["kind"] == "change" and r["dep"] == did and r["day"] <= d:
                    cv = r["crit"]
            crit[did] = cv
        out = []
        for (did, aid), od in sorted(open_.items()):
            a = adv[aid]
            acc = None
            for r in reqs:
                if r["kind"] == "accept" and r["dep"] == did and r["aid"] == aid \
                        and r["day"] <= d <= r["until"]:
                    acc = r["until"] if acc is None else max(acc, r["until"])
            fix_by = od + sla(sev[aid])
            ex = aid in expl and expl[aid] <= d
            out.append({"deployment_id": did, "advisory_id": aid, "version": run[did][a["pkg"]],
                        "opened_day": od, "fix_by": fix_by, "exploited": ex,
                        "overdue": acc is None and d > fix_by, "accepted_until": acc,
                        "_w": 0 if acc is not None else crit[did] * sev[aid] * (10 if ex else 1)
                        * (5 if d > fix_by else 1)})
        return out


def fields(e):
    return {k: e[k] for k in ("deployment_id", "advisory_id", "version", "opened_day", "fix_by",
                              "exploited", "overdue", "accepted_until")}


class Prog:
    def __init__(self, api, seed):
        self.api = api
        self.rng = random.Random(seed)
        self.H = 0
        self.released = set()
        self.advs = []
        self.n = 0
        self.dep_ids = ["d1", "d2"]
        self.oracle = Oracle({"d1": 3, "d2": 5})

    def post(self, path, tok, body):
        return self.api.call("POST", path, tok, body)

    def step(self):
        rng, o = self.rng, self.oracle
        r = rng.random()
        day = self.H + rng.choice([0, 0, 0, 1, 2, 5])
        if r < 0.18 or not self.released:
            p, v = rng.choice(PKGS), rng.choice(VERS)
            resp = self.post("/releases", "feed", {"package": p, "version": v, "day": day})
            if resp.status_code == 201:
                self.released.add((p, v))
                o.add(kind="release", day=day)
                self.H = max(self.H, day)
        elif r < 0.30:
            self.n += 1
            aid = "A%d" % self.n
            lo = rng.choice([None] + VERS[:3])
            hi = rng.choice(VERS[1:] + [None])
            if lo and hi and vt(lo) >= vt(hi):
                lo = None
            rg = [{"introduced": lo, "fixed": hi}]
            sev = rng.choice([30, 50, 75, 95])
            p = rng.choice(PKGS)
            resp = self.post("/advisories", "feed", {"advisory_id": aid, "package": p, "ranges": rg,
                                                     "severity": sev, "likelihood": 100, "day": day})
            if resp.status_code == 201:
                self.advs.append(aid)
                o.add(kind="advisory", day=day, aid=aid, pkg=p, ranges=rg, severity=sev)
                self.H = max(self.H, day)
        elif r < 0.38 and self.advs:
            aid = rng.choice(self.advs)
            body = {"day": day}
            rec = {"kind": "amend", "day": day, "aid": aid}
            if rng.random() < 0.6:
                lo = rng.choice([None] + VERS[:3])
                hi = rng.choice(VERS[1:] + [None])
                if lo and hi and vt(lo) >= vt(hi):
                    lo = None
                body["ranges"] = [{"introduced": lo, "fixed": hi}]
                rec["ranges"] = body["ranges"]
            if rng.random() < 0.6 or "ranges" not in body:
                body["severity"] = rng.choice([30, 50, 75, 95])
                rec["severity"] = body["severity"]
            resp = self.post("/advisories/%s/amendments" % aid, "feed", body)
            if resp.status_code == 200:
                o.add(**rec)
                self.H = max(self.H, day)
        elif r < 0.40 and self.advs:
            aid = rng.choice(self.advs)
            resp = self.post("/advisories/%s/withdrawal" % aid, "feed", {"day": day})
            if resp.status_code == 200:
                o.add(kind="withdraw", day=day, aid=aid)
                self.H = max(self.H, day)
        elif r < 0.46 and self.advs:
            aid = rng.choice(self.advs)
            since = rng.randint(0, day)
            resp = self.post("/advisories/%s/exploited" % aid, "feed", {"day": day, "since": since})
            if resp.status_code == 200:
                o.add(kind="exploited", day=day, aid=aid, since=since)
                self.H = max(self.H, day)
        elif r < 0.50:
            did = rng.choice(self.dep_ids)
            c = rng.randint(1, 5)
            resp = self.post("/deployments/%s/changes" % did, "ops", {"day": day, "criticality": c})
            if resp.status_code == 200:
                o.add(kind="change", day=day, dep=did, crit=c)
                self.H = max(self.H, day)
        elif r < 0.56 and self.advs:
            did = rng.choice(self.dep_ids)
            aid = rng.choice(self.advs)
            until = day + rng.randint(0, 20)
            resp = self.post("/acceptances", "ops", {"deployment_id": did, "advisory_id": aid,
                                                     "until": until, "day": day})
            if resp.status_code == 201:
                o.add(kind="accept", day=day, dep=did, aid=aid, until=until)
                self.H = max(self.H, day)
        else:
            did = rng.choice(self.dep_ids)
            sday = day if rng.random() < 0.5 else rng.randint(max(0, self.H - 16), self.H + 1)
            pool = sorted(self.released)
            pk = rng.sample(pool, min(len(pool), rng.randint(0, 3)))
            seen = {}
            for p, v in pk:
                seen[p] = v
            pkgs = sorted(seen.items())
            resp = self.post("/deployments/%s/scans" % did, "scan",
                             {"day": sday, "packages": [{"package": p, "version": v} for p, v in pkgs]})
            if resp.status_code == 200:
                o.add(kind="scan", day=sday, dep=did, pkgs=pkgs)
                self.H = max(self.H, sday)
            else:
                assert resp.status_code == 409 and resp.json()["error"]["code"] == "stale_time", resp.text

    def check(self, d, known):
        c = self.oracle.cut(known)
        want = self.oracle.world(d, c)
        q = "/exposures?limit=500&as_of=%d" % d + ("" if known is None else "&known=%d" % known)
        got = self.api.call("GET", q, "ops").json()
        assert [fields(e) for e in got["exposures"]] == [fields(e) for e in want], (d, known)
        s = self.api.call("GET", q.replace("/exposures?limit=500&", "/summary?"), "ops").json()
        exp = {"day": d, "open_exposures": len(want),
               "overdue": sum(1 for e in want if e["overdue"]),
               "exploited_open": sum(1 for e in want if e["exploited"]),
               "risk": sum(e["_w"] for e in want)}
        assert s == exp, (d, known, s, exp)


@pytest.mark.parametrize("seed", range(40))
def test_timeline_oracle(api, seed):
    prog = Prog(api, seed)
    for _ in range(60):
        prog.step()
    H = api.call("GET", "/summary", "ops").json()["day"]
    assert H == prog.H
    for d in sorted({0, H // 2, max(0, H - 3), H}):
        prog.check(d, None)
    rng = random.Random(seed)
    for _ in range(8):
        k = rng.randint(0, H)
        d = rng.randint(0, k)
        prog.check(d, k)
    # live reading equals the as_of=highest world
    live = api.call("GET", "/exposures?limit=500", "ops").json()["exposures"]
    assert [fields(e) for e in live] == [fields(e) for e in prog.oracle.world(H, INF)]


# ---------------------------------------------------------------- targeted
def setup_basic(api):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert api.call("POST", "/releases", "feed", {"package": "libz", "version": v, "day": 0}).status_code == 201
    assert api.call("POST", "/advisories", "feed", {"advisory_id": "A1", "package": "libz",
                                                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                                    "severity": 75, "likelihood": 100, "day": 1}).status_code == 201


def scan(api, did, v, day):
    return api.call("POST", "/deployments/%s/scans" % did, "scan",
                    {"day": day, "packages": [{"package": "libz", "version": v}]})


def test_advisory_fields_amend_withdraw(api):
    setup_basic(api)
    a = api.call("GET", "/advisories/A1", "ops").json()["advisory"]
    assert a["amended_day"] is None and a["withdrawn_day"] is None
    assert scan(api, "d1", "1.0.0", 2).status_code == 200
    r = api.call("POST", "/advisories/A1/amendments", "feed", {"day": 3, "severity": 95})
    assert r.status_code == 200 and r.json()["advisory"]["severity"] == 95 and r.json()["advisory"]["amended_day"] == 3
    e = api.call("GET", "/exposures", "ops").json()["exposures"][0]
    assert e["opened_day"] == 2 and e["fix_by"] == 2 + 7
    assert api.call("POST", "/advisories/A1/amendments", "feed", {"day": 4}).status_code == 422
    assert api.call("POST", "/advisories/A1/amendments", "feed", {"day": 4, "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}]}).status_code == 200
    assert api.call("GET", "/exposures", "ops").json()["exposures"] == []
    w = api.call("POST", "/advisories/A1/withdrawal", "feed", {"day": 5})
    assert w.status_code == 200 and w.json()["advisory"]["withdrawn_day"] == 5
    for path, body in (("amendments", {"day": 6, "severity": 1}), ("withdrawal", {"day": 6}),
                       ("exploited", {"day": 6})):
        r = api.call("POST", "/advisories/A1/" + path, "feed", body)
        assert r.status_code == 409 and r.json()["error"]["code"] == "withdrawn"
    assert api.call("POST", "/advisories/NOPE/withdrawal", "feed", {"day": 6}).status_code == 404


def test_exploited_since(api):
    setup_basic(api)
    assert scan(api, "d1", "1.0.0", 2).status_code == 200
    for bad in (-1, 9, 1.5, True, "x"):
        r = api.call("POST", "/advisories/A1/exploited", "feed", {"day": 8, "since": bad})
        assert r.status_code == 422, bad
    r = api.call("POST", "/advisories/A1/exploited", "feed", {"day": 8, "since": 0})
    assert r.status_code == 409 and r.json()["error"]["code"] == "before_publication"
    r = api.call("POST", "/advisories/A1/exploited", "feed", {"day": 8, "since": 5})
    assert r.status_code == 200 and r.json()["advisory"]["exploited_day"] == 5
    g = lambda q: api.call("GET", q, "ops").json()
    assert g("/exposures?as_of=4")["exposures"][0]["exploited"] is False
    assert g("/exposures?as_of=5")["exposures"][0]["exploited"] is True
    assert g("/exposures?as_of=6&known=8")["exposures"][0]["exploited"] is True
    assert g("/exposures?as_of=6&known=7")["exposures"][0]["exploited"] is False


def test_late_scan_window_and_effect(api):
    setup_basic(api)
    assert scan(api, "d1", "1.2.0", 20).status_code == 200
    assert scan(api, "d1", "1.0.0", 5).status_code == 409      # 15 below the highest
    assert scan(api, "d1", "1.0.0", 6).status_code == 200      # exactly 14 below
    h = api.call("GET", "/summary", "ops").json()
    assert h["day"] == 20
    d = api.call("GET", "/deployments/d1", "ops").json()["deployment"]
    assert d["packages"][0]["version"] == "1.2.0" and d["last_scan_day"] == 20
    g = lambda q: api.call("GET", q, "ops").json()
    e = g("/exposures?as_of=10")["exposures"]
    assert len(e) == 1 and e[0]["opened_day"] == 6 and e[0]["version"] == "1.0.0"
    assert g("/exposures?as_of=10&known=20")["exposures"][0]["opened_day"] == 6
    assert g("/exposures?as_of=10&known=19")["exposures"] == []     # the late scan had not been accepted
    assert g("/exposures")["exposures"] == []
    assert g("/summary?as_of=10")["open_exposures"] == 1


def test_known_validation_order(api):
    setup_basic(api)
    assert scan(api, "d1", "1.0.0", 4).status_code == 200
    code = lambda q: api.call("GET", q, "ops").status_code
    assert code("/exposures?known=4") == 422
    assert code("/summary?known=4") == 422
    assert code("/exposures?as_of=2&known=1") == 422
    assert code("/exposures?as_of=2&known=5") == 422
    assert code("/exposures?as_of=2&known=4") == 200
    assert code("/exposures?as_of=5&known=4") == 422        # as_of above highest is checked first
    assert code("/exposures?deployment_id=nope&known=4") == 404
    assert code("/exposures?as_of=2&known=04") == 422


def test_acceptances(api):
    setup_basic(api)
    assert scan(api, "d1", "1.0.0", 2).status_code == 200
    p = lambda tok, body: api.call("POST", "/acceptances", tok, body)
    ok = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
    assert p("feed", ok).status_code == 403 and p("scan", ok).status_code == 403
    assert p("tt2", ok).status_code == 404
    assert p("ops", dict(ok, deployment_id="zz")).status_code == 404
    assert p("ops", dict(ok, advisory_id="zz")).status_code == 409
    assert p("ops", dict(ok, until=11)).status_code == 422
    r = p("tt1", ok)
    assert r.status_code == 201 and r.json() == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                                                "from": 12, "until": 40}}
    e = api.call("GET", "/exposures", "ops").json()["exposures"][0]
    assert e["accepted_until"] == 40 and e["overdue"] is False and e["fix_by"] == 32
    s = api.call("GET", "/summary", "ops").json()
    assert s == {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0}
    api.call("POST", "/deployments/d1/scans", "scan", {"day": 13, "packages": []})
    assert p("ops", dict(ok, day=14)).json()["error"]["code"] == "not_exposed"


def test_plan_ignores_accepted(api):
    setup_basic(api)
    assert scan(api, "d1", "1.0.0", 2).status_code == 200
    r = api.call("POST", "/acceptances", "ops", {"deployment_id": "d1", "advisory_id": "A1", "until": 50, "day": 3})
    assert r.status_code == 201
    plan = api.call("POST", "/plans", "ops", {"day": 3, "slots": 5}).json()["plan"]
    assert plan["upgrades"] == []


def test_stage3_export_import(api):
    setup_basic(api)
    assert scan(api, "d1", "1.0.0", 7).status_code == 200
    doc = api.call("GET", "/_test/export").json()
    import hashlib
    import json
    ev = doc["events"]
    payload = {"reset": doc["reset"], "events": ev, "floor": 0}
    ck = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    old = {"format": "exposure-export", "version": 3, "reset": doc["reset"], "events": ev, "floor": 0, "checksum": ck}
    assert api.call("POST", "/_test/import", None, old).status_code == 204
    assert scan(api, "d1", "1.0.0", 6).status_code == 409           # below the highest day of the document
    assert api.call("GET", "/exposures?as_of=2&known=6", "ops").status_code == 422
    assert api.call("GET", "/exposures?as_of=2&known=7", "ops").status_code == 200
    assert scan(api, "d1", "1.0.0", 8).status_code == 200
    out = api.call("GET", "/_test/export").json()
    assert out["version"] == 4
    assert api.call("POST", "/_test/import", None, out).status_code == 204
    assert api.call("GET", "/_test/export").json() == out


def test_export_roundtrip_with_late_scans(api):
    prog = Prog(api, 7)
    for _ in range(80):
        prog.step()
    H = prog.H
    before = [api.call("GET", "/exposures?limit=500&as_of=%d&known=%d" % (d, k), "ops").json()
              for d, k in ((H // 2, H), (H // 3, H // 2 + 1), (0, H))]
    doc = api.call("GET", "/_test/export").json()
    assert api.call("POST", "/_test/import", None, doc).status_code == 204
    after = [api.call("GET", "/exposures?limit=500&as_of=%d&known=%d" % (d, k), "ops").json()
             for d, k in ((H // 2, H), (H // 3, H // 2 + 1), (0, H))]
    assert before == after
    assert api.call("GET", "/_test/export").json() == doc

import copy

from conftest import RESET


def rel(api, pkg, ver, day=0):
    r = api.call("POST", "/releases", "feed", {"package": pkg, "version": ver, "day": day})
    assert r.status_code == 201, r.text


def adv(api, aid, pkg, ranges, sev=75, lk=120, day=0):
    r = api.call("POST", "/advisories", "feed", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                                  "severity": sev, "likelihood": lk, "day": day})
    assert r.status_code == 201, r.text
    return r.json()


def scan(api, dep, pkgs, day):
    r = api.call("POST", "/deployments/%s/scans" % dep, "scan",
                 {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
    assert r.status_code == 200, r.text
    return r.json()


def test_health_and_auth(api):
    assert api.call("GET", "/health").status_code == 200
    assert api.call("POST", "/releases", None, {}).status_code == 401
    assert api.call("POST", "/releases", "nope", {}).status_code == 401
    assert api.call("POST", "/releases", "ops", {}).status_code == 403
    assert api.call("GET", "/summary", "feed").status_code == 403
    assert api.call("GET", "/deployments/d2", "tt1").status_code == 404
    assert api.call("GET", "/deployments/d1", "tt1").status_code == 200
    assert api.call("GET", "/nothing", "ops").json()["error"]["code"] == "not_found"


def test_validation(api):
    r = api.call("POST", "/releases", "feed", {"package": "libz", "version": "01.0.0", "day": 0})
    assert r.status_code == 422
    for bad in ("1.0", "1.0.0 ", "1.0.0\n", "1234567890.0.0", "a.b.c"):
        assert api.call("POST", "/releases", "feed", {"package": "libz", "version": bad, "day": 0}).status_code == 422
    assert api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0, "x": 1}).status_code == 422
    assert api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": True}).status_code == 422
    assert api.call("POST", "/releases", "feed", b"{bad").status_code == 422
    assert api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}, key=False).status_code == 422


def test_exposure_lifecycle_and_summary(api):
    for v in ("1.0.0", "1.2.0", "1.10.0", "1.9.0"):
        rel(api, "libz", v)
    assert api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.2.0", "day": 0}).status_code == 409
    scan(api, "d1", [("libz", "1.0.0")], 4)
    a = adv(api, "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], day=5)
    assert a["advisory"]["published_day"] == 5
    ex = api.call("GET", "/exposures", "ops").json()
    assert ex["exposures"] == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                "version": "1.0.0", "opened_day": 5, "fix_by": 35, "exploited": False,
                                "overdue": False, "accepted_until": None, "via": ["libz"]}]
    s = api.call("GET", "/summary", "ops").json()
    assert s == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75}
    # stale
    r = api.call("POST", "/releases", "feed", {"package": "libz", "version": "2.0.0", "day": 1})
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"
    # exploit
    r = api.call("POST", "/advisories/A1/exploited", "feed", {"day": 6})
    assert r.status_code == 200 and r.json()["advisory"]["exploited_day"] == 6
    assert api.call("POST", "/advisories/A1/exploited", "feed", {"day": 7}).json()["error"]["code"] == "already_exploited"
    assert api.call("GET", "/summary", "ops").json()["risk"] == 3 * 75 * 10
    # plan on a window day: d1 windows 0,3 -> day 7 is 0
    r = api.call("POST", "/plans", "ops", {"day": 7, "slots": 5})
    assert r.status_code == 201
    ups = r.json()["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]
    assert api.call("POST", "/plans", "ops", {"day": 7, "slots": 5}).json()["error"]["code"] == "already_planned"
    # scan carrying out the upgrade closes it
    scan(api, "d1", [("libz", "1.2.0")], 7)
    assert api.call("GET", "/exposures", "ops").json()["exposures"] == []
    # scan unknown release
    r = api.call("POST", "/deployments/d1/scans", "scan", {"day": 8, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert r.json()["error"]["code"] == "unknown_release"


def test_idempotency_and_tokens(api):
    body = {"package": "libz", "version": "1.0.0", "day": 3}
    r1 = api.call("POST", "/releases", "feed", body, key="same")
    r2 = api.call("POST", "/releases", "feed", body, key="same")
    assert r1.status_code == 201 and r2.status_code == 201 and r1.json() == r2.json()
    r3 = api.call("POST", "/releases", "feed", dict(body, version="1.0.1"), key="same")
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "idempotency_key_reuse"
    # refusal replay after the day moves on
    r = api.call("POST", "/releases", "feed", dict(body, day=1, version="3.0.0"), key="stale")
    assert r.json()["error"]["code"] == "stale_time"
    api.call("POST", "/releases", "feed", dict(body, day=9, version="4.0.0"))
    r = api.call("POST", "/releases", "feed", dict(body, day=1, version="3.0.0"), key="stale")
    assert r.json()["error"]["code"] == "stale_time"
    # tokens
    r = api.call("POST", "/tokens", "ops", {"team_id": "t1", "token": "new1", "day": 12})
    assert r.status_code == 200 and r.json() == {"token": {"team_id": "t1", "day": 12}}
    assert api.call("GET", "/deployments/d1", "tt1").status_code == 401
    assert api.call("GET", "/deployments/d1", "new1").status_code == 200
    assert api.call("POST", "/tokens", "ops", {"team_id": "t2", "token": "tt1", "day": 12}).json()["error"]["code"] == "token_taken"
    assert api.call("POST", "/tokens", "ops", {"team_id": "zz", "token": "q", "day": 12}).status_code == 404
    assert api.call("POST", "/tokens", "ops", {"team_id": "t1", "feed": True, "token": "q", "day": 12}).status_code == 422
    r = api.call("POST", "/tokens", "ops", {"feed": True, "token": "feed2", "day": 12})
    assert r.status_code == 200
    assert api.call("POST", "/releases", "feed", {"package": "p", "version": "1.0.0", "day": 13}).status_code == 401
    assert api.call("POST", "/releases", "feed2", {"package": "p", "version": "1.0.0", "day": 13}).status_code == 201


def test_pagination(api):
    rel(api, "libz", "1.0.0")
    for i in range(5):
        adv(api, "A%d" % i, "libz", [{"introduced": None, "fixed": None}])
    scan(api, "d1", [("libz", "1.0.0")], 1)
    scan(api, "d2", [("libz", "1.0.0")], 1)
    r = api.call("GET", "/exposures?limit=4", "ops").json()
    assert len(r["exposures"]) == 4 and r["has_more"] is True
    last = r["exposures"][-1]
    r2 = api.call("GET", "/exposures?limit=500&after=%s/%s" % (last["deployment_id"], last["advisory_id"]), "ops").json()
    assert len(r2["exposures"]) == 6 and r2["has_more"] is False
    assert api.call("GET", "/exposures?limit=0", "ops").status_code == 422
    assert api.call("GET", "/exposures?after=bad", "ops").status_code == 422
    assert api.call("GET", "/exposures?deployment_id=zz", "ops").status_code == 404
    assert api.call("GET", "/exposures?deployment_id=d2", "tt1").status_code == 404
    assert len(api.call("GET", "/exposures", "tt1").json()["exposures"]) == 5


def test_export_import_roundtrip(api):
    rel(api, "libz", "1.0.0")
    adv(api, "A1", "libz", [{"introduced": None, "fixed": "2.0.0"}])
    scan(api, "d1", [("libz", "1.0.0")], 2)
    api.call("POST", "/plans", "ops", {"day": 3, "slots": 2})
    doc = api.call("GET", "/_test/export").json()
    api.reset()
    assert api.call("GET", "/exposures", "ops").json()["exposures"] == []
    assert api.c.post("/_test/import", json=doc).status_code == 204
    assert api.call("GET", "/_test/export").json() == doc
    assert len(api.call("GET", "/exposures", "ops").json()["exposures"]) == 1
    bad = copy.deepcopy(doc)
    bad["events"][0]["day"] = 99
    assert api.c.post("/_test/import", json=bad).status_code == 422
    assert api.c.post("/_test/import", json={"x": 1}).status_code == 422
    assert api.call("GET", "/_test/export").json() == doc


def test_reset_validation(api):
    bad = copy.deepcopy(RESET)
    bad["ops_token"] = "tt1"
    assert api.c.post("/_test/reset", json=bad).status_code == 422
    bad = copy.deepcopy(RESET)
    bad["deployments"][0]["windows"] = [1, 1]
    assert api.c.post("/_test/reset", json=bad).status_code == 422
    assert api.call("GET", "/deployments/d1", "ops").status_code == 200


def test_change_and_plan_constraints(api):
    rel(api, "libz", "1.0.0")
    rel(api, "libz", "2.0.0")
    adv(api, "A1", "libz", [{"introduced": None, "fixed": "2.0.0"}])
    scan(api, "d1", [("libz", "1.0.0")], 1)
    r = api.call("POST", "/deployments/d1/changes", "ops", {"day": 2, "windows": [2]})
    assert r.status_code == 200 and r.json()["deployment"]["windows"] == [2]
    assert api.call("POST", "/deployments/d1/changes", "ops", {"day": 2}).status_code == 422
    # day 3 -> 3%7=3, no longer a window
    assert api.call("POST", "/plans", "ops", {"day": 3, "slots": 5}).json()["plan"]["upgrades"] == []
    assert api.call("POST", "/plans", "ops", {"day": 9, "slots": 0}).json()["plan"]["upgrades"] == []
    assert len(api.call("POST", "/plans", "ops", {"day": 16, "slots": 3}).json()["plan"]["upgrades"]) == 1

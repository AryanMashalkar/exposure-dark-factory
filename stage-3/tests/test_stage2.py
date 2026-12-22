import hashlib
import json

from exposure.state import canon

from conftest import RESET


def rel(api, pkg, ver, eco=None, day=0, tok="feed"):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    return api.call("POST", "/releases", tok, b)


def adv(api, aid, pkg, ranges, eco=None, sev=75, day=0):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": 100, "day": day}
    if eco:
        b["ecosystem"] = eco
    r = api.call("POST", "/advisories", "feed", b)
    assert r.status_code == 201, r.text
    return r


def scan(api, dep, pkgs, day):
    """pkgs: list of (eco, package, version)"""
    r = api.call("POST", "/deployments/%s/scans" % dep, "scan",
                 {"day": day, "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in pkgs]})
    assert r.status_code == 200, r.text
    return r


def test_ecosystem_fields_and_independence(api):
    r = rel(api, "libz", "1.0.0")
    assert r.json() == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}
    assert rel(api, "libz", "2.0", "heron").status_code == 201
    assert rel(api, "libz", "1.0.0", "wren").status_code == 201  # same name, other package
    assert rel(api, "libz", "2.0.0", "heron").status_code == 409  # equivalent to 2.0
    assert rel(api, "libz", "0!2.0", "heron").status_code == 409
    for bad in (None, "", "PLAIN", "rust", 3):
        r = api.call("POST", "/releases", "feed", {"package": "x", "version": "1.0.0", "day": 0, "ecosystem": bad})
        assert r.status_code == 422, bad
    assert rel(api, "x", "1.0", "plain").status_code == 422
    assert rel(api, "x", "1" * 70, "crane").status_code == 422
    adv(api, "A1", "libz", [{"introduced": None, "fixed": "2.0"}], eco="heron")
    scan(api, "d1", [("heron", "libz", "1.0")], 1) if False else None
    assert api.call("POST", "/deployments/d1/scans", "scan", {"day": 1, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}).json()["error"]["code"] == "unknown_release"
    rel(api, "libz", "1.0", "heron")
    r = scan(api, "d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0.0"), ("plain", "libz", "1.0.0")], 2)
    pk = r.json()["deployment"]["packages"]
    assert [(p["ecosystem"], p["package"]) for p in pk] == [("heron", "libz"), ("plain", "libz"), ("wren", "libz")]
    assert pk[0]["version"] == "1.0.0"  # text as scanned, equivalent to released 1.0
    ex = api.call("GET", "/exposures", "ops").json()["exposures"]
    assert len(ex) == 1 and ex[0]["ecosystem"] == "heron" and ex[0]["version"] == "1.0.0"
    opened = ex[0]["opened_day"]
    scan(api, "d1", [("heron", "libz", "1.0")], 3)  # equivalent text: same exposure, text updated
    ex = api.call("GET", "/exposures?ecosystem=heron", "ops").json()["exposures"]
    assert ex[0]["version"] == "1.0" and ex[0]["opened_day"] == opened
    assert api.call("GET", "/exposures?ecosystem=wren", "ops").json()["exposures"] == []
    assert api.call("GET", "/exposures?ecosystem=", "ops").status_code == 422
    assert api.call("GET", "/exposures?ecosystem=rust", "ops").status_code == 422
    r = api.call("POST", "/deployments/d1/scans", "scan", {"day": 4, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]})
    assert r.status_code == 422


def test_shared_slots_yank_and_freeze(api):
    body = dict(RESET)
    body["deployments"] = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 3, "windows": list(range(7))}
                           for i in range(1, 5)]
    api.reset(body)
    for v in ("1.0", "2.0", "3.0"):
        assert rel(api, "libz", v, "heron").status_code == 201
    for v in ("1.0.0", "2.0.0"):
        assert rel(api, "up", v).status_code == 201
    adv(api, "H1", "libz", [{"introduced": None, "fixed": "2.0"}], eco="heron")
    adv(api, "P1", "up", [{"introduced": None, "fixed": "2.0.0"}])
    for d in ("d1", "d2", "d3"):
        scan(api, d, [("heron", "libz", "1.0")], 1)
    scan(api, "d4", [("plain", "up", "1.0.0")], 1)
    # three heron riders share one slot; the plain upgrade takes the second
    r = api.call("POST", "/plans", "ops", {"day": 2, "slots": 2}).json()["plan"]["upgrades"]
    assert sorted((u["deployment_id"], u["ecosystem"], u["version"]) for u in r) == [
        ("d1", "heron", "2.0"), ("d2", "heron", "2.0"), ("d3", "heron", "2.0"), ("d4", "plain", "2.0.0")]
    # yank 2.0: next plan moves to 3.0, never 2.0
    y = api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 3})
    assert y.status_code == 200 and y.json() == {"yank": {"ecosystem": "heron", "package": "libz",
                                                          "version": "2.0", "day": 3}}
    assert api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}
                    ).json()["error"]["code"] == "already_yanked"
    assert api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "9.0", "day": 3}
                    ).json()["error"]["code"] == "unknown_release"
    assert api.call("POST", "/yanks", "ops", {"package": "libz", "version": "1.0", "day": 3}).status_code == 403
    # freeze d2 on day 4
    f = api.call("POST", "/freezes", "tt1", {"deployment_id": "d2", "from": 4, "until": 5, "day": 3})
    assert f.status_code == 201 and f.json() == {"freeze": {"deployment_id": "d2", "from": 4, "until": 5, "day": 3}}
    assert api.call("POST", "/freezes", "tt1", {"deployment_id": "d2", "from": 2, "until": 5, "day": 3}).status_code == 422
    assert api.call("POST", "/freezes", "tt1", {"deployment_id": "zz", "from": 4, "until": 5, "day": 3}).status_code == 404
    assert api.call("POST", "/freezes", "tt2", {"deployment_id": "d2", "from": 4, "until": 5, "day": 3}).status_code == 404
    assert api.call("POST", "/freezes", "feed", {"deployment_id": "d2", "from": 4, "until": 5, "day": 3}).status_code == 403
    r = api.call("POST", "/plans", "ops", {"day": 4, "slots": 5}).json()["plan"]["upgrades"]
    heron = sorted((u["deployment_id"], u["version"]) for u in r if u["ecosystem"] == "heron")
    assert heron == [("d1", "3.0"), ("d3", "3.0")]  # d2 frozen, 2.0 yanked
    r = api.call("POST", "/plans", "ops", {"day": 6, "slots": 5}).json()["plan"]["upgrades"]
    assert ("d2", "heron", "3.0") in [(u["deployment_id"], u["ecosystem"], u["version"]) for u in r]


def test_import_stage1_export(api):
    reset = RESET
    rel_ev = {"k": "release", "day": 0, "package": "libz", "version": "1.0.0",
              "idem": {"caller": "feed", "key": "r1", "method": "POST", "path": "/releases",
                       "body": canon({"package": "libz", "version": "1.0.0", "day": 0}), "status": 201,
                       "resp": {"release": {"package": "libz", "version": "1.0.0", "day": 0}}}}
    events = [rel_ev]
    doc = {"format": "exposure-export", "version": 1, "reset": reset, "events": events,
           "checksum": hashlib.sha256(canon({"reset": reset, "events": events}).encode()).hexdigest()}
    assert api.c.post("/_test/import", json=doc).status_code == 204
    r = api.call("POST", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}, key="r1")
    assert r.status_code == 201 and r.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 0}}
    assert rel(api, "libz", "1.0.0").status_code == 409
    bad = dict(doc, checksum="0" * 64)
    assert api.c.post("/_test/import", json=bad).status_code == 422
    out = api.call("GET", "/_test/export").json()
    assert out["version"] == 3 and out["events"][:1] == events
    assert api.c.post("/_test/import", json=out).status_code == 204


def test_dashboard_served(api):
    r = api.c.get("/dashboard")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    html = r.text
    for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day",
                "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk",
                "exposures-ecosystem", 'data-testid="exposures"'):
        assert tid in html
    assert "http://" not in html.replace("http://www.w3.org", "") and "https://" not in html
    assert json.dumps(["", "plain", "wren", "heron", "crane"])  # option values listed in the page
    for v in ('value=""', 'value="plain"', 'value="wren"', 'value="heron"', 'value="crane"'):
        assert v in html


def test_equivalence_and_validation(api):
    def rel(eco, v, day=0, **kw):
        return api.call("POST", "/releases", "feed", dict({"ecosystem": eco, "package": "lib", "version": v, "day": day}, **kw))
    assert rel("heron", "2.0").status_code == 201
    for dup in ("2.0.0", "0!2.0", "2.0.0.0"):
        assert rel("heron", dup).json()["error"]["code"] == "already_released", dup
    assert rel("wren", "1.0.0+a").status_code == 201
    assert rel("wren", "1.0.0+b").status_code == 409
    assert rel("crane", "1.2").status_code == 201 and rel("crane", "1.2-0").status_code == 409
    # same name, other ecosystem, is a separate package
    assert rel("plain", "1.0.0").status_code == 201
    for bad in (None, "", "Plain", "pip", 3):
        assert rel("plain", "5.0.0", ecosystem=bad).status_code == 422, bad
    assert api.call("GET", "/exposures?ecosystem=", "ops").status_code == 422
    assert api.call("GET", "/exposures?ecosystem=rust", "ops").status_code == 422
    assert api.call("GET", "/exposures?ecosystem=wren", "ops").status_code == 200
    # scan by equivalence; rescan with equivalent text keeps the exposure
    r = api.call("POST", "/advisories", "feed", {"advisory_id": "A1", "ecosystem": "heron", "package": "lib",
                                                 "ranges": [{"introduced": None, "fixed": "3.0"}],
                                                 "severity": 50, "likelihood": 1, "day": 1})
    assert r.status_code == 201
    s = api.call("POST", "/deployments/d1/scans", "scan", {"day": 2, "packages": [
        {"ecosystem": "heron", "package": "lib", "version": "2.0.0"}]})
    assert s.status_code == 200 and s.json()["deployment"]["packages"][0]["version"] == "2.0.0"
    s = api.call("POST", "/deployments/d1/scans", "scan", {"day": 5, "packages": [
        {"ecosystem": "heron", "package": "lib", "version": "0!2"}]})
    ex = api.call("GET", "/exposures", "ops").json()["exposures"][0]
    assert ex["opened_day"] == 2 and ex["fix_by"] == 92 and ex["version"] == "0!2" and ex["ecosystem"] == "heron"
    dup = api.call("POST", "/deployments/d1/scans", "scan", {"day": 6, "packages": [
        {"ecosystem": "heron", "package": "lib", "version": "2.0"}, {"ecosystem": "heron", "package": "lib", "version": "2.0.0"}]})
    assert dup.status_code == 422
    y = api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "lib", "version": "2.0.0.0", "day": 6})
    assert y.status_code == 200 and y.json()["yank"]["version"] == "2.0"
    assert api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "lib", "version": "2", "day": 6}).json()["error"]["code"] == "already_yanked"
    assert api.call("POST", "/yanks", "feed", {"ecosystem": "heron", "package": "lib", "version": "9.9", "day": 6}).json()["error"]["code"] == "unknown_release"
    assert api.call("POST", "/yanks", "ops", {"package": "lib", "version": "1.0.0", "day": 6}).status_code == 403
